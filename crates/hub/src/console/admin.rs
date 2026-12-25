use super::*;
use crate::store::llm::{LlmUsageRecord, LlmUsageTotals, SettlementKind};
use sha2::{Digest, Sha256};

// Only compile-time identifiers reach SQL. All values are bound JSON.
fn resource(name: &str) -> Result<(&'static str, &'static str, &'static str)> {
    Ok(match name{
 "endpoints"=>("llm_endpoints","id","vendor,base_url,protocol,region,compliance,enabled"),
 "routes"=>("llm_routes","id","endpoint_id,credential_id,group_key,enabled"),
 "grants"=>("llm_team_route_grants","team_id,route_id","is_exclusive_override,enabled"),
 "models"=>("llm_model_registry","id","public_model_id,upstream_model_id,display_name,supports_thinking,group_key,context_window,max_output_tokens,cost_version,billing_version,currency,cost_rates,billing_rates,enabled"),
 "bindings"=>("llm_model_bindings","team_id,route_id,model","group_key,enabled"),
 "budgets"=>("llm_budget_rules","team_id,scope,subject,period","cap_micro"),
 "fx"=>("llm_pricing_fx","month_start,currency","cny_micro_per_unit"),
 "credentials"=>("llm_credentials","id","endpoint_id,key_hint,enabled"),
 _=>return Err(S::NOT_FOUND)
 })
}
const IDENTIFIER: &str = "(SELECT value FROM identities WHERE user_id=u.id AND verified ORDER BY created_at,kind,value LIMIT 1)";
const RECENT: &str = "last_seen_at DESC NULLS LAST, created_at DESC, id DESC";

// One snapshot and one vote per user, even for members of multiple organizations.
pub(super) async fn users(State(c): State<C>) -> Result<Json<Value>> {
    let sql = format!(
        r#"
        WITH accounts AS (
          SELECT u.id AS user_id, u.display_name, {IDENTIFIER} AS identifier,
            CASE WHEN u.disabled_at IS NULL THEN 'active' ELSE 'disabled' END AS status,
            ARRAY(SELECT t.name FROM team_memberships m JOIN teams t ON t.id=m.team_id
                  WHERE m.user_id=u.id AND t.deleted_at IS NULL ORDER BY t.name) AS organizations,
            COALESCE(d.items,'[]'::jsonb) AS devices,
            d.items->0->>'app_version' AS app_version,
            d.items->0->>'last_seen_at' AS last_seen_at
          FROM users u CROSS JOIN LATERAL (
            SELECT jsonb_agg(jsonb_build_object('name',name,'platform',platform,
              'app_version',app_version,'last_seen_at',last_seen_at) ORDER BY {RECENT}) AS items
            FROM devices WHERE user_id=u.id AND revoked_at IS NULL
          ) d
        )
        SELECT jsonb_build_object(
          'users',COALESCE((SELECT jsonb_agg(a ORDER BY last_seen_at::timestamptz DESC NULLS LAST,user_id)
                            FROM accounts a),'[]'::jsonb),
          'version_summary',COALESCE((SELECT jsonb_agg(v ORDER BY app_version IS NULL,count DESC,app_version)
            FROM (SELECT app_version,count(*) AS count FROM accounts GROUP BY app_version) v),'[]'::jsonb)
        )"#
    );
    Ok(Json(
        sqlx::query_scalar(&sql)
            .fetch_one(&c.pool)
            .await
            .map_err(db)?,
    ))
}

pub(super) async fn list(State(c): State<C>, Path(name): Path<String>) -> Result<Json<Vec<Value>>> {
    let sql=match name.as_str(){

 "members"=>format!("SELECT m.team_id,m.user_id,m.role,m.member_note,u.display_name,m.gateway_disabled,
    {IDENTIFIER} AS identifier,NOT m.gateway_disabled AS enabled,
    d.app_version,d.platform AS device_platform,d.name AS device_name,d.last_seen_at,
    COALESCE(d.total,0) AS active_device_count
    FROM team_memberships m JOIN users u ON u.id=m.user_id
    JOIN teams t ON t.id=m.team_id AND t.deleted_at IS NULL
    LEFT JOIN LATERAL (SELECT app_version,platform,name,last_seen_at,count(*) OVER () AS total
      FROM devices WHERE user_id=u.id AND revoked_at IS NULL ORDER BY {RECENT} LIMIT 1) d ON true"),
 "pending"=>"SELECT id,team_id,user_id,usage_day,model_id,reserved_micro FROM llm_intents WHERE status='pending_reconcile'".into(),
 _=>{let (table,pk,cols)=resource(&name)?;let filter=if pk.starts_with("team_id,"){" WHERE EXISTS(SELECT FROM teams WHERE id=team_id AND deleted_at IS NULL)"}else{""};format!("SELECT {pk},{cols} FROM {table}{filter}")}
 };
    Ok(Json(
        sqlx::query_scalar(&format!("SELECT to_jsonb(x) FROM ({sql}) x"))
            .fetch_all(&c.pool)
            .await
            .map_err(db)?,
    ))
}
pub(super) fn uuid(v: &Value, k: &str) -> Result<Uuid> {
    v[k].as_str().ok_or(S::BAD_REQUEST)?.parse().map_err(bad)
}
fn foreign_key_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|code| code.as_ref() == "23503")
}
fn credential_in_use(routes: i64) -> Response {
    (
        S::CONFLICT,
        Json(json!({"error": "credential_in_use", "routes": routes})),
    )
        .into_response()
}
/// A failed DELETE leaves the transaction aborted, so roll it back before
/// counting route references on a fresh pool connection.
async fn credential_conflict_after_fk(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &PgPool,
    id: Uuid,
) -> Result<Response> {
    let _ = tx.rollback().await;
    let routes: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_routes WHERE credential_id=$1")
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(db)?;
    Ok(credential_in_use(routes))
}
pub(super) async fn remove(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(name): Path<String>,
    Json(v): Json<Value>,
) -> Result<Response> {
    let mut tx = c.pool.begin().await.map_err(db)?;
    if matches!(name.as_str(), "members" | "bindings" | "grants" | "budgets") {
        management::active(&mut tx, uuid(&v, "team_id")?).await?;
    }
    let mut cancel = None;
    if name == "members" {
        let t = uuid(&v, "team_id")?;
        let u = uuid(&v, "user_id")?;
        let n = sqlx::query(
            "UPDATE team_memberships SET gateway_disabled=true WHERE team_id=$1 AND user_id=$2",
        )
        .bind(t)
        .bind(u)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if n.rows_affected() != 1 {
            return Err(S::CONFLICT);
        }
        cancel = Some((t, u));
    } else {
        if name == "fx" {
            return Err(S::METHOD_NOT_ALLOWED);
        }
        let (table, pk, _) = resource(&name)?;
        if name == "credentials" {
            let routes: i64 =
                sqlx::query_scalar("SELECT count(*) FROM llm_routes WHERE credential_id=$1")
                    .bind(uuid(&v, "id")?)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            if routes > 0 {
                return Ok(credential_in_use(routes));
            }
        }
        let keys = pk
            .split(',')
            .map(|s| format!("t.{s}=x.{s}"))
            .collect::<Vec<_>>()
            .join(" AND ");
        let deleted = sqlx::query(&format!(
            "DELETE FROM {table} t USING jsonb_populate_record(NULL::{table},$1) x WHERE {keys}"
        ))
        .bind(&v)
        .execute(&mut *tx)
        .await;
        match deleted {
            Ok(n) if n.rows_affected() == 1 => {}
            Ok(_) => return Err(S::NOT_FOUND),
            Err(e) if foreign_key_violation(&e) => {
                if name == "credentials" {
                    return credential_conflict_after_fk(tx, &c.pool, uuid(&v, "id")?).await;
                }
                let _ = tx.rollback().await;
                return Ok((
                    S::CONFLICT,
                    Json(json!({"error": "resource_in_use", "resource": name})),
                )
                    .into_response());
            }
            Err(e) => return Err(bad(e)),
        }
    }
    audit(&mut tx, a.id, &format!("remove.{name}"), target(&v))
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    if let (Some(g), Some((t, u))) = (&c.gateway, cancel) {
        g.runtime().cancel_member(t, u);
    }
    Ok(S::NO_CONTENT.into_response())
}
fn target(v: &Value) -> Value {
    let mut out = json!({});
    for k in [
        "id", "team_id", "route_id", "model", "user_id", "enabled", "release",
    ] {
        if let Ok(id) = uuid(v, k) {
            out[k] = json!(id)
        } else if let Some(b) = v[k].as_bool() {
            out[k] = json!(b)
        }
    }
    out
}
pub(super) async fn write(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(name): Path<String>,
    Json(mut v): Json<Value>,
) -> Result<Json<Value>> {
    if !v.is_object() {
        return Err(S::BAD_REQUEST);
    }
    let mut tx = c.pool.begin().await.map_err(db)?;
    if matches!(name.as_str(), "members" | "bindings" | "grants" | "budgets") {
        management::active(&mut tx, uuid(&v, "team_id")?).await?;
    }
    if name == "credentials" {
        let endpoint = uuid(&v, "endpoint_id")?;
        let enabled = v["enabled"].as_bool().ok_or(S::BAD_REQUEST)?;
        if v["id"].is_null() {
            v["id"] = json!(Uuid::new_v4())
        }
        let id = uuid(&v, "id")?;
        if let Some(secret) = v["key"].as_str().filter(|s| !s.is_empty()) {
            let url: String =
                sqlx::query_scalar("SELECT base_url FROM llm_endpoints WHERE id=$1 FOR SHARE")
                    .bind(endpoint)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(bad)?;
            let sealed = c
                .gateway
                .as_ref()
                .ok_or(S::SERVICE_UNAVAILABLE)?
                .master()
                .seal_route(id, endpoint, &url, secret)
                .map_err(bad)?;
            sqlx::query("INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,key_hint,enabled) VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(id) DO UPDATE SET endpoint_id=$2,key_version=$3,key_nonce=$4,encrypted_api_key=$5,key_hint=$6,enabled=$7")
 .bind(id).bind(endpoint).bind(sealed.key_version).bind(sealed.nonce.as_slice()).bind(sealed.ciphertext).bind(crate::llm::vault::key_hint(secret)).bind(enabled).execute(&mut *tx).await.map_err(bad)?;
        } else if sqlx::query(
            "UPDATE llm_credentials SET enabled=$3 WHERE id=$1 AND endpoint_id=$2",
        )
        .bind(id)
        .bind(endpoint)
        .bind(enabled)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected()
            != 1
        {
            return Err(S::BAD_REQUEST);
        }
    } else if name == "members" {
        let note = v["member_note"].as_str();
        if sqlx::query("UPDATE team_memberships SET member_note=COALESCE($3,member_note),gateway_disabled=CASE WHEN $4::boolean THEN false ELSE gateway_disabled END WHERE team_id=$1 AND user_id=$2")
            .bind(uuid(&v, "team_id")?)
            .bind(uuid(&v, "user_id")?)
            .bind(note).bind(v["restore"]==true)
            .execute(&mut *tx)
            .await
            .map_err(bad)?
            .rows_affected()
            != 1
        {
            return Err(S::NOT_FOUND);
        }
    } else if name == "pending" {
        reconcile(&mut tx, &v).await?
    } else {
        let (table, pk, cols) = resource(&name)?;
        if pk == "id" && v["id"].is_null() {
            v["id"] = json!(Uuid::new_v4())
        }
        if name == "endpoints" {
            let url =
                url::Url::parse(v["base_url"].as_str().ok_or(S::BAD_REQUEST)?).map_err(bad)?;
            if url.scheme() != "https"
                || url.domain().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(S::BAD_REQUEST);
            }
        }
        let updates = cols
            .split(',')
            .map(|col| format!("{col}=excluded.{col}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql=format!("INSERT INTO {table}({pk},{cols}) SELECT {pk},{cols} FROM jsonb_populate_record(NULL::{table},$1) ON CONFLICT({pk}) DO UPDATE SET {updates}");
        sqlx::query(&sql)
            .bind(&v)
            .execute(&mut *tx)
            .await
            .map_err(bad)?;
    }
    let ids = target(&v);
    audit(&mut tx, a.id, &format!("write.{name}"), ids.clone())
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(ids))
}
async fn reconcile(tx: &mut sqlx::PgConnection, v: &Value) -> Result<()> {
    let id = uuid(v, "id")?;
    let r=sqlx::query("SELECT team_id,user_id,usage_day,model_id,billing_rates::bigint[] AS rates FROM llm_intents WHERE id=$1 AND status='pending_reconcile' FOR UPDATE").bind(id).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(S::CONFLICT)?;
    if v["release"] == true {
        sqlx::query("UPDATE llm_intents SET status='settled',billing_micro=0,cost_original_micro=0,cost_cny_micro=0 WHERE id=$1").bind(id).execute(tx).await.map_err(db)?;
        return Ok(());
    }
    let count = |k: &str| {
        v[k].as_i64()
            .filter(|x| (0..=i32::MAX as i64).contains(x))
            .ok_or(S::BAD_REQUEST)
    };
    let tokens = crate::llm::usage::TokenUsage {
        input_tokens: count("input")?,
        output_tokens: count("output")?,
        cache_read_tokens: count("read")?,
        cache_write_tokens: count("write")?,
    };
    if tokens.is_empty() {
        return Err(S::BAD_REQUEST);
    }
    let billed = crate::llm::usage::cost_micro(
        &tokens,
        &crate::store::gateway::prices(r.get("rates")).map_err(db)?,
    );
    crate::store::postgres::record_in(
        tx,
        &LlmUsageRecord {
            intent_id: Some(id),
            team_id: r.get("team_id"),
            user_id: r.get("user_id"),
            model_id: r.get("model_id"),
            usage_day: r.get("usage_day"),
            device_id: Uuid::nil(),
            settlement: SettlementKind::Exact,
            status_code: 200,
            latency_ms: 0,
            stream: false,
            totals: LlmUsageTotals {
                request_count: 1,
                input_tokens: tokens.input_tokens,
                output_tokens: tokens.output_tokens,
                cache_read_tokens: tokens.cache_read_tokens,
                cache_write_tokens: tokens.cache_write_tokens,
                cost_micro_cny: billed,
            },
        },
    )
    .await
    .map_err(db)
}
pub(super) async fn preview(
    State(c): State<C>,
    Path(team): Path<Uuid>,
    h: HeaderMap,
) -> Result<Response> {
    let data =
        sqlx::query_as("SELECT sha256,content_type,bytes FROM team_icon_assets WHERE team_id=$1")
            .bind(team)
            .fetch_optional(&c.pool)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?;
    Ok(crate::icons::response(data, &h))
}
pub(super) async fn icon(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(team): Path<Uuid>,
    h: HeaderMap,
    body: Bytes,
) -> Result<S> {
    let (mode, preset, asset) = if header(&h, "content-type")?.starts_with("application/json") {
        let v: Value = serde_json::from_slice(&body).map_err(bad)?;
        match v["icon_mode"].as_str() {
            Some("none") => ("none", None, None),
            Some("preset") => (
                "preset",
                Some(v["icon_preset"].as_str().ok_or(S::BAD_REQUEST)?.to_owned()),
                None,
            ),
            _ => return Err(S::BAD_REQUEST),
        }
    } else {
        static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
        let permit = SLOT.try_acquire().map_err(|_| S::TOO_MANY_REQUESTS)?;
        let bytes = tokio::task::spawn_blocking(move || {
            let _slot = permit;
            crate::icons::normalize(&body)
        })
        .await
        .map_err(db)??;
        ("uploaded", None, Some(bytes))
    };
    let mut tx = c.pool.begin().await.map_err(db)?;
    let hash = asset.as_ref().map(|b| hex::encode(Sha256::digest(b)));
    management::active(&mut tx, team).await?;
    sqlx::query("UPDATE teams SET icon_mode=$2,icon_preset=$3,icon_sha256=$4,icon_content_type=$5 WHERE id=$1 RETURNING id").bind(team).bind(mode).bind(preset).bind(&hash).bind(hash.as_ref().map(|_|"image/png")).fetch_one(&mut *tx).await.map_err(bad)?;
    sqlx::query("DELETE FROM team_icon_assets WHERE team_id=$1")
        .bind(team)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    if let Some(bytes) = asset {
        sqlx::query("INSERT INTO team_icon_assets VALUES($1,$2,'image/png',$3)")
            .bind(team)
            .bind(hash)
            .bind(bytes)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    audit(&mut tx, a.id, "icon", json!({"team_id":team,"mode":mode}))
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(S::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::PgStore;

    #[tokio::test]
    async fn delete_stage_fk_violation_rolls_back_and_reports_credential_in_use(
    ) -> anyhow::Result<()> {
        let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
            return Ok(());
        };
        let root = PgStore::connect(&url, 2).await?;
        let schema = format!("console_cred_fk_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(root.pool())
            .await?;
        let sep = if url.contains('?') { "&" } else { "?" };
        let pg =
            PgStore::connect(&format!("{url}{sep}options=-c%20search_path%3D{schema}"), 3).await?;
        pg.migrate().await?;
        let endpoint = Uuid::new_v4();
        let credential = Uuid::new_v4();
        let route = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled)
             VALUES($1,'siliconflow','https://api.siliconflow.cn','cn','approved',true)",
        )
        .bind(endpoint)
        .execute(pg.pool())
        .await?;
        sqlx::query(
            "INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,key_hint,enabled)
             VALUES($1,$2,1,$3,$4,'***',true)",
        )
        .bind(credential)
        .bind(endpoint)
        .bind(vec![0u8; 12])
        .bind(vec![1u8; 32])
        .execute(pg.pool())
        .await?;
        sqlx::query(
            "INSERT INTO llm_routes(id,endpoint_id,credential_id,group_key,enabled)
             VALUES($1,$2,$3,'siliconflow',true)",
        )
        .bind(route)
        .bind(endpoint)
        .bind(credential)
        .execute(pg.pool())
        .await?;
        let mut tx = pg.pool().begin().await?;
        let err = sqlx::query("DELETE FROM llm_credentials WHERE id=$1")
            .bind(credential)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(foreign_key_violation(&err), "{err}");
        // The failed DELETE aborted `tx`; the fallback must roll it back and
        // count references on the pool instead of reusing the aborted tx.
        let response = credential_conflict_after_fk(tx, pg.pool(), credential)
            .await
            .map_err(|status| anyhow::anyhow!("unexpected status {status}"))?;
        assert_eq!(response.status(), S::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
        let body: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(body, json!({"error": "credential_in_use", "routes": 1}));
        let _ = sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(root.pool())
            .await;
        Ok(())
    }
}
