use super::*;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, Webauthn, WebauthnBuilder,
};
enum Flow {
    Register(Box<PasskeyRegistration>),
    Login(Box<PasskeyAuthentication>),
}
type Challenges = HashMap<(Uuid, bool), (Instant, Flow)>;
pub(super) struct Web {
    rp: Webauthn,
    flows: Mutex<Challenges>,
}
impl Web {
    pub(super) fn from_env() -> anyhow::Result<Option<Self>> {
        let Ok(origin) = std::env::var("HUB_CONSOLE_ORIGIN") else {
            return Ok(None);
        };
        let url = url::Url::parse(&origin)?;
        anyhow::ensure!(url.scheme() == "https", "HTTPS required");
        let rp = WebauthnBuilder::new(
            url.domain()
                .ok_or_else(|| anyhow::anyhow!("domain required"))?,
            &url,
        )?
        .build()?;
        Ok(Some(Self {
            rp,
            flows: Mutex::default(),
        }))
    }
    fn challenge(&self, id: Uuid, reg: bool, flow: Option<Flow>) -> Result<Option<Flow>> {
        let mut flows = self.flows.lock().map_err(db)?;
        flows.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(120));
        if let Some(f) = flow {
            if flows.len() >= 256 {
                return Err(S::TOO_MANY_REQUESTS);
            }
            flows.insert((id, reg), (Instant::now(), f));
            Ok(None)
        } else {
            Ok(flows.remove(&(id, reg)).map(|(_, f)| f))
        }
    }
}
pub(super) async fn register(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    let w = c.web.as_ref().ok_or(S::NOT_FOUND)?;
    let id = a.id;
    if v.is_null() {
        let name: String = sqlx::query_scalar("SELECT username FROM console_accounts WHERE id=$1")
            .bind(id)
            .fetch_one(&c.pool)
            .await
            .map_err(db)?;
        let (start, flow) =
            w.rp.start_passkey_registration(id, &name, &name, None)
                .map_err(bad)?;
        w.challenge(id, true, Some(Flow::Register(Box::new(flow))))?;
        return Ok(Json(json!(start)));
    }
    let Some(Flow::Register(flow)) = w.challenge(id, true, None)? else {
        return Err(S::BAD_REQUEST);
    };
    let key =
        w.rp.finish_passkey_registration(&serde_json::from_value(v).map_err(bad)?, &flow)
            .map_err(bad)?;
    let mut tx = c.pool.begin().await.map_err(db)?;
    if let Some(t) = a.team {
        management::active(&mut tx, t).await?;
    }
    sqlx::query("INSERT INTO console_passkeys(id,account_id,credential) VALUES($1,$2,$3)")
        .bind(key.cred_id().to_vec())
        .bind(id)
        .bind(json!(key))
        .execute(&mut *tx)
        .await
        .map_err(bad)?;
    audit(&mut tx, id, "passkey.register", json!({}))
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(json!(true)))
}
pub(super) async fn start(
    State(c): State<C>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    if header(&h, "x-console-csrf")? != "login" {
        return Err(S::FORBIDDEN);
    }
    let w = c.web.as_ref().ok_or(S::NOT_FOUND)?;
    let keys:Vec<(Uuid,sqlx::types::Json<Passkey>)>=sqlx::query_as("SELECT a.id,p.credential FROM console_accounts a JOIN console_passkeys p ON a.id=p.account_id WHERE a.username=$1 AND a.status='active' AND (a.team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=a.team_id AND archived_at IS NULL)) AND (a.locked_until IS NULL OR a.locked_until<now())").bind(v["username"].as_str()).fetch_all(&c.pool).await.map_err(db)?;
    let id = keys.first().ok_or(S::UNAUTHORIZED)?.0;
    let keys: Vec<_> = keys.into_iter().map(|(_, k)| k.0).collect();
    let (start, flow) = w.rp.start_passkey_authentication(&keys).map_err(bad)?;
    w.challenge(id, false, Some(Flow::Login(Box::new(flow))))?;
    Ok(Json(json!(start)))
}
pub(super) async fn verify(
    c: &Console,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    v: Value,
) -> Result<bool> {
    let w = c.web.as_ref().ok_or(S::NOT_FOUND)?;
    let Some(Flow::Login(flow)) = w.challenge(id, false, None)? else {
        return Ok(false);
    };
    let result =
        w.rp.finish_passkey_authentication(&serde_json::from_value(v).map_err(bad)?, &flow)
            .map_err(bad)?;
    let cid = result.cred_id().to_vec();
    let sqlx::types::Json(mut key): sqlx::types::Json<Passkey> = sqlx::query_scalar(
        "SELECT credential FROM console_passkeys WHERE account_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(id)
    .bind(&cid)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    key.update_credential(&result).ok_or(S::UNAUTHORIZED)?;
    sqlx::query("UPDATE console_passkeys SET credential=$1 WHERE id=$2")
        .bind(json!(key))
        .bind(cid)
        .execute(tx)
        .await
        .map_err(db)?;
    Ok(true)
}
