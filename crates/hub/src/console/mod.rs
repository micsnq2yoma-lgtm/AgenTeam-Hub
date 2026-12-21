//! Dedicated listener. No client bearer tokens or trust in forwarded identity.
mod admin;
mod billing;
#[cfg(target_os = "linux")]
mod passkey;
use crate::{
    crypto::{ct_eq, random_token, token_digest},
    llm::{LlmGateway, MasterKey},
};
use argon2::{
    password_hash::{rand_core::OsRng, SaltString},
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
};
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, StatusCode as S},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
const COOKIE: &str = "__Host-hub-console";
type Result<T> = std::result::Result<T, S>;
fn db(_: impl std::fmt::Display) -> S {
    S::INTERNAL_SERVER_ERROR
}
fn bad(_: impl std::fmt::Display) -> S {
    S::BAD_REQUEST
}
struct Console {
    pool: PgPool,
    key: MasterKey,
    gateway: Option<Arc<LlmGateway>>,
    #[cfg(target_os = "linux")]
    web: Option<passkey::Web>,
}
type C = Arc<Console>;
#[derive(Clone)]
struct Actor {
    id: Uuid,
    team: Option<Uuid>,
    digest: Vec<u8>,
}
impl Actor {
    fn admin(&self) -> Result<()> {
        if self.team.is_some() {
            Err(S::NOT_FOUND)
        } else {
            Ok(())
        }
    }
    fn check(&self, t: Uuid) -> Result<()> {
        if self.team.is_some_and(|id| id != t) {
            Err(S::NOT_FOUND)
        } else {
            Ok(())
        }
    }
}
pub fn auth_key() -> anyhow::Result<MasterKey> {
    MasterKey::from_env("HUB_CONSOLE_KEY", "HUB_CONSOLE_KEY_PREV")?
        .ok_or_else(|| anyhow::anyhow!("missing HUB_CONSOLE_KEY"))
}
fn otp(s: &str) -> anyhow::Result<TOTP> {
    let raw = Secret::Encoded(s.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid seed"))?;
    Ok(TOTP::new(Algorithm::SHA1, 6, 0, 30, raw)?)
}
pub async fn create(
    pool: &PgPool,
    key: &MasterKey,
    name: &str,
    team: Option<Uuid>,
    password: &str,
    seed: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        (16..=256).contains(&password.chars().count())
            && password.chars().any(char::is_alphabetic)
            && password.chars().any(|c| c.is_ascii_digit())
            && password.chars().any(|c| c.is_ascii_punctuation())
            && !password.to_lowercase().contains(&name.to_lowercase()),
        "strong password required"
    );
    otp(seed)?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map_err(|_| anyhow::anyhow!("hash failed"))?
        .to_string();
    let id = Uuid::new_v4();
    let sealed = key.encrypt(id, "console-totp", seed)?;
    let mut tx = pool.begin().await?;
    sqlx::query("LOCK TABLE console_accounts IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    if team.is_none() {
        anyhow::ensure!(
            !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT FROM console_accounts WHERE role='super_admin')"
            )
            .fetch_one(&mut *tx)
            .await?,
            "already bootstrapped"
        );
    }
    sqlx::query("INSERT INTO console_accounts(id,username,role,team_id,password_hash,totp_secret_enc,key_version,nonce) VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
 .bind(id).bind(name).bind(if team.is_some(){"org_viewer"}else{"super_admin"}).bind(team).bind(hash).bind(sealed.ciphertext).bind(sealed.key_version).bind(sealed.nonce.as_slice()).execute(&mut *tx).await?;
    audit(&mut tx, id, "cli.create", json!({"team":team})).await?;
    tx.commit().await?;
    Ok(())
}
async fn audit(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    action: &str,
    target: Value,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO console_audit_log(actor,action,target) VALUES($1,$2,$3)")
        .bind(id)
        .bind(action)
        .bind(target)
        .execute(conn)
        .await?;
    Ok(())
}
pub fn router(
    pool: PgPool,
    key: MasterKey,
    gateway: Option<Arc<LlmGateway>>,
) -> anyhow::Result<Router> {
    let state = Arc::new(Console {
        pool,
        key,
        gateway,
        #[cfg(target_os = "linux")]
        web: passkey::Web::from_env()?,
    });
    let routes = Router::new()
        .route("/api/session", get(session).delete(logout))
        .route("/api/bills/{team}", get(billing::report))
        .route(
            "/api/admin/{resource}",
            get(admin::list).put(admin::write).delete(admin::remove),
        )
        .route(
            "/api/admin/icons/{team}",
            put(admin::icon)
                .get(admin::preview)
                .layer(DefaultBodyLimit::max(2 << 20)),
        );
    #[cfg(target_os = "linux")]
    let routes = routes.route("/api/passkey/register", post(passkey::register));
    let routes = routes
        .route_layer(middleware::from_fn_with_state(state.clone(), guard))
        .route("/api/login", post(login));
    #[cfg(target_os = "linux")]
    let routes = routes.route("/api/passkey/start", post(passkey::start));
    #[cfg(target_os = "linux")]
    let passkeys = state.web.is_some();
    #[cfg(not(target_os = "linux"))]
    let passkeys = false;
    Ok(routes
        .route(
            "/api/features",
            get(move || async move { Json(json!({"passkeys":passkeys})) }),
        )
        .layer(DefaultBodyLimit::max(65536))
        .layer(middleware::map_response(|mut r: Response| async move {
            r.headers_mut()
                .insert("cache-control", "no-store".parse().unwrap());
            r
        }))
        .with_state(state))
}
fn header<'a>(h: &'a HeaderMap, k: &str) -> Result<&'a str> {
    h.get(k).and_then(|s| s.to_str().ok()).ok_or(S::FORBIDDEN)
}
fn csrf(digest: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(digest))
}
async fn guard(State(c): State<C>, mut req: Request, next: Next) -> Result<Response> {
    let cookie = header(req.headers(), "cookie")
        .ok()
        .and_then(|v| {
            v.split(';')
                .find_map(|x| x.trim().strip_prefix("__Host-hub-console="))
        })
        .ok_or(S::UNAUTHORIZED)?;
    let digest = token_digest(cookie);
    let (id,team)=sqlx::query_as::<_,(Uuid,Option<Uuid>)>("SELECT a.id,a.team_id FROM console_sessions s JOIN console_accounts a ON a.id=s.account_id WHERE s.digest=$1 AND s.expires_at>now() AND a.status='active' AND (a.team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=a.team_id AND archived_at IS NULL))").bind(&digest).fetch_optional(&c.pool).await.map_err(db)?.ok_or(S::UNAUTHORIZED)?;
    let actor = Actor { id, team, digest };
    if req.uri().path().starts_with("/api/admin/") {
        actor.admin()?;
    }
    if let (Some(team), Some(path)) = (actor.team, req.uri().path().strip_prefix("/api/bills/")) {
        if path.parse::<Uuid>().ok() != Some(team) {
            return Err(S::NOT_FOUND);
        }
    }
    if req.method() != axum::http::Method::GET
        && !ct_eq(
            header(req.headers(), "x-console-csrf")?.as_bytes(),
            csrf(&actor.digest).as_bytes(),
        )
    {
        return Err(S::FORBIDDEN);
    }
    req.extensions_mut().insert(actor);
    Ok(next.run(req).await)
}
async fn session(Extension(a): Extension<Actor>) -> Json<Value> {
    Json(json!({"team_id":a.team,"csrf":csrf(&a.digest)}))
}
async fn logout(State(c): State<C>, Extension(a): Extension<Actor>) -> Result<S> {
    sqlx::query("DELETE FROM console_sessions WHERE digest=$1")
        .bind(a.digest)
        .execute(&c.pool)
        .await
        .map_err(db)?;
    Ok(S::NO_CONTENT)
}
#[derive(serde::Deserialize)]
struct Login {
    username: String,
    password: String,
    totp: String,
    #[cfg(target_os = "linux")]
    assertion: Option<Value>,
}
async fn login(State(c): State<C>, h: HeaderMap, Json(form): Json<Login>) -> Result<Response> {
    if header(&h, "x-console-csrf")? != "login" {
        return Err(S::FORBIDDEN);
    }
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _slot = SLOTS.try_acquire().map_err(|_| S::TOO_MANY_REQUESTS)?;
    let mut tx = c.pool.begin().await.map_err(db)?;
    let row=sqlx::query("SELECT *,coalesce(locked_until>now(),false) AS locked FROM console_accounts WHERE username=$1 AND status='active' FOR UPDATE").bind(&form.username).fetch_optional(&mut *tx).await.map_err(db)?;
    let Some(row) = row else {
        audit(&mut tx, Uuid::nil(), "login.denied", json!({}))
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        return Err(S::UNAUTHORIZED);
    };
    let id: Uuid = row.get("id");
    if row.get::<bool, _>("locked") {
        return Err(S::TOO_MANY_REQUESTS);
    }
    let now = chrono::Utc::now().timestamp();
    let hash: String = row.get("password_hash");
    let password = form.password;
    let valid = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).is_ok_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
    })
    .await
    .map_err(db)?;
    #[cfg(target_os = "linux")]
    let valid = if let Some(assertion) = form.assertion {
        passkey::verify(&c, &mut tx, id, assertion)
            .await
            .unwrap_or(false)
    } else {
        valid
    };
    let seed = c
        .key
        .decrypt(
            id,
            "console-totp",
            row.get("key_version"),
            row.get("nonce"),
            row.get("totp_secret_enc"),
        )
        .map_err(db)?;
    if !valid
        || now / 30 <= row.get::<i64, _>("last_step")
        || !otp(&seed).map_err(db)?.check(&form.totp, now as u64)
    {
        sqlx::query("UPDATE console_accounts SET failed_attempts=(failed_attempts+1)%5,locked_until=CASE WHEN failed_attempts>=4 THEN now()+interval '10 minutes' END WHERE id=$1").bind(id).execute(&mut *tx).await.map_err(db)?;
        audit(&mut tx, id, "login.denied", json!({}))
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        return Err(S::UNAUTHORIZED);
    }
    sqlx::query(
        "UPDATE console_accounts SET last_step=$2,failed_attempts=0,locked_until=NULL WHERE id=$1",
    )
    .bind(id)
    .bind(now / 30)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let token = random_token("cs_");
    sqlx::query("DELETE FROM console_sessions WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    sqlx::query("INSERT INTO console_sessions VALUES($1,$2,now()+interval '15 minutes')")
        .bind(token_digest(&token))
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    audit(&mut tx, id, "login", json!({})).await.map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok((
        [(
            "set-cookie",
            format!("{COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=900"),
        )],
        Json(json!({"ok":true})),
    )
        .into_response())
}
