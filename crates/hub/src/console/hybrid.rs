//! Organization reasoning-effort policy, the global hybrid routing template
//! (overseas ZenMux/OpenRouter + domestic SiliconFlow, with optional overseas
//! primary/backup cross-failover) and atomic one-click application.

use super::*;
use crate::llm::effort;
use crate::store::llm::HybridFailoverMode;

const MAX_MODELS: usize = 500;
const MAX_TOKEN_LEN: usize = 200;

const UPSERT_BACKUP_SQL: &str = "INSERT INTO llm_model_bindings
   (team_id,route_id,model,group_key,enabled,priority_rank)
 VALUES($1,$2,$3,$4,true,2)
 ON CONFLICT(team_id,route_id,model) DO UPDATE SET
   enabled=true,
   group_key=EXCLUDED.group_key,
   priority_rank=2";

#[derive(Clone)]
struct TeamPolicy {
    member_daily_cap_micro: i64,
    member_monthly_cap_micro: Option<i64>,
    team_daily_cap_micro: i64,
    team_monthly_cap_micro: Option<i64>,
    member_max_concurrent: i16,
    member_rpm_limit: i16,
    require_device_pop: bool,
    hide_reasoning_effort: bool,
    allowed_reasoning_efforts: Option<Vec<String>>,
    default_reasoning_effort: Option<String>,
    hybrid_failover_mode: String,
}

impl Default for TeamPolicy {
    fn default() -> Self {
        TeamPolicy {
            member_daily_cap_micro: 50_000_000,
            member_monthly_cap_micro: None,
            team_daily_cap_micro: 200_000_000,
            team_monthly_cap_micro: None,
            member_max_concurrent: 3,
            member_rpm_limit: 20,
            require_device_pop: true,
            hide_reasoning_effort: false,
            allowed_reasoning_efforts: None,
            default_reasoning_effort: None,
            hybrid_failover_mode: HybridFailoverMode::StrictSingle.as_str().into(),
        }
    }
}

impl TeamPolicy {
    fn json(&self, team_id: Uuid) -> Value {
        json!({
            "team_id": team_id,
            "member_daily_cap_micro": self.member_daily_cap_micro,
            "member_monthly_cap_micro": self.member_monthly_cap_micro,
            "team_daily_cap_micro": self.team_daily_cap_micro,
            "team_monthly_cap_micro": self.team_monthly_cap_micro,
            "member_max_concurrent": self.member_max_concurrent,
            "member_rpm_limit": self.member_rpm_limit,
            "require_device_pop": self.require_device_pop,
            "hide_reasoning_effort": self.hide_reasoning_effort,
            "allowed_reasoning_efforts": self.allowed_reasoning_efforts,
            "default_reasoning_effort": self.default_reasoning_effort,
            "hybrid_failover_mode": self.hybrid_failover_mode,
        })
    }
}

const POLICY_COLUMNS: &str = "member_daily_cap_micro, member_monthly_cap_micro, \
    team_daily_cap_micro, team_monthly_cap_micro, member_max_concurrent, member_rpm_limit, \
    require_device_pop, hide_reasoning_effort, allowed_reasoning_efforts, \
    default_reasoning_effort, hybrid_failover_mode";

fn policy_from_row(row: &sqlx::postgres::PgRow) -> Result<TeamPolicy> {
    Ok(TeamPolicy {
        member_daily_cap_micro: row.try_get("member_daily_cap_micro").map_err(db)?,
        member_monthly_cap_micro: row.try_get("member_monthly_cap_micro").map_err(db)?,
        team_daily_cap_micro: row.try_get("team_daily_cap_micro").map_err(db)?,
        team_monthly_cap_micro: row.try_get("team_monthly_cap_micro").map_err(db)?,
        member_max_concurrent: row.try_get("member_max_concurrent").map_err(db)?,
        member_rpm_limit: row.try_get("member_rpm_limit").map_err(db)?,
        require_device_pop: row.try_get("require_device_pop").map_err(db)?,
        hide_reasoning_effort: row.try_get("hide_reasoning_effort").map_err(db)?,
        allowed_reasoning_efforts: row.try_get("allowed_reasoning_efforts").map_err(db)?,
        default_reasoning_effort: row.try_get("default_reasoning_effort").map_err(db)?,
        hybrid_failover_mode: row.try_get("hybrid_failover_mode").map_err(db)?,
    })
}

async fn active_team(c: &C, team_id: Uuid) -> Result<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM teams WHERE id=$1 AND archived_at IS NULL)",
    )
    .bind(team_id)
    .fetch_one(&c.pool)
    .await
    .map_err(db)?;
    if exists {
        Ok(())
    } else {
        Err(S::NOT_FOUND)
    }
}

/// `GET /api/admin/teams/{team}/llm-policy`.
pub(super) async fn get_policy(
    State(c): State<C>,
    Path(team_id): Path<Uuid>,
) -> Result<Json<Value>> {
    active_team(&c, team_id).await?;
    let sql = format!("SELECT {POLICY_COLUMNS} FROM team_llm_policies WHERE team_id=$1");
    let row = sqlx::query(&sql)
        .bind(team_id)
        .fetch_optional(&c.pool)
        .await
        .map_err(db)?;
    let policy = match row {
        Some(row) => policy_from_row(&row)?,
        None => TeamPolicy::default(),
    };
    Ok(Json(policy.json(team_id)))
}

/// `PUT /api/admin/teams/{team}/llm-policy`.
pub(super) async fn put_policy(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(team_id): Path<Uuid>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    if !v.is_object() {
        return Err(S::BAD_REQUEST);
    }
    let mut tx = c.pool.begin().await.map_err(db)?;
    management::active(&mut tx, team_id).await?;
    let sql = format!("SELECT {POLICY_COLUMNS} FROM team_llm_policies WHERE team_id=$1 FOR UPDATE");
    let row = sqlx::query(&sql)
        .bind(team_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let mut policy = match row {
        Some(row) => policy_from_row(&row)?,
        None => TeamPolicy::default(),
    };
    if let Some(value) = v.get("hide_reasoning_effort").filter(|v| !v.is_null()) {
        policy.hide_reasoning_effort = value.as_bool().ok_or(S::BAD_REQUEST)?;
    }
    match v.get("allowed_reasoning_efforts") {
        None => {}
        Some(Value::Null) => policy.allowed_reasoning_efforts = None,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                policy.allowed_reasoning_efforts = None;
            } else {
                let mut levels = Vec::with_capacity(items.len());
                for item in items {
                    levels.push(item.as_str().ok_or(S::BAD_REQUEST)?.to_string());
                }
                policy.allowed_reasoning_efforts =
                    Some(effort::canonical_subset(&levels).ok_or(S::BAD_REQUEST)?);
            }
        }
        Some(_) => return Err(S::BAD_REQUEST),
    }
    match v.get("default_reasoning_effort") {
        None => {}
        Some(Value::Null) => policy.default_reasoning_effort = None,
        Some(Value::String(level)) if effort::rank(level).is_some() => {
            policy.default_reasoning_effort = Some(level.clone());
        }
        Some(_) => return Err(S::BAD_REQUEST),
    }
    match v.get("hybrid_failover_mode") {
        None => {}
        Some(value) => {
            let raw = value.as_str().ok_or(S::BAD_REQUEST)?;
            policy.hybrid_failover_mode = HybridFailoverMode::parse(raw)
                .ok_or(S::BAD_REQUEST)?
                .as_str()
                .into();
        }
    }
    sqlx::query(
        "INSERT INTO team_llm_policies
         (team_id, member_daily_cap_micro, member_monthly_cap_micro, team_daily_cap_micro,
          team_monthly_cap_micro, member_max_concurrent, member_rpm_limit,
          require_device_pop, hide_reasoning_effort, allowed_reasoning_efforts,
          default_reasoning_effort, hybrid_failover_mode, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
         ON CONFLICT(team_id) DO UPDATE SET
           member_daily_cap_micro=EXCLUDED.member_daily_cap_micro,
           member_monthly_cap_micro=EXCLUDED.member_monthly_cap_micro,
           team_daily_cap_micro=EXCLUDED.team_daily_cap_micro,
           team_monthly_cap_micro=EXCLUDED.team_monthly_cap_micro,
           member_max_concurrent=EXCLUDED.member_max_concurrent,
           member_rpm_limit=EXCLUDED.member_rpm_limit,
           require_device_pop=EXCLUDED.require_device_pop,
           hide_reasoning_effort=EXCLUDED.hide_reasoning_effort,
           allowed_reasoning_efforts=EXCLUDED.allowed_reasoning_efforts,
           default_reasoning_effort=EXCLUDED.default_reasoning_effort,
           hybrid_failover_mode=EXCLUDED.hybrid_failover_mode,
           updated_at=EXCLUDED.updated_at",
    )
    .bind(team_id)
    .bind(policy.member_daily_cap_micro)
    .bind(policy.member_monthly_cap_micro)
    .bind(policy.team_daily_cap_micro)
    .bind(policy.team_monthly_cap_micro)
    .bind(policy.member_max_concurrent)
    .bind(policy.member_rpm_limit)
    .bind(policy.require_device_pop)
    .bind(policy.hide_reasoning_effort)
    .bind(policy.allowed_reasoning_efforts.clone())
    .bind(policy.default_reasoning_effort.clone())
    .bind(&policy.hybrid_failover_mode)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    audit(
        &mut tx,
        a.id,
        "write.llm_policy",
        json!({
            "team_id": team_id,
            "hide_reasoning_effort": policy.hide_reasoning_effort,
            "allowed_reasoning_efforts": policy.allowed_reasoning_efforts,
            "default_reasoning_effort": policy.default_reasoning_effort,
            "hybrid_failover_mode": policy.hybrid_failover_mode,
        }),
    )
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(policy.json(team_id)))
}

struct TemplateRow {
    overseas_route_id: Option<Uuid>,
    overseas_backup_route_id: Option<Uuid>,
    domestic_route_id: Option<Uuid>,
    failover_mode: String,
    overseas_model_ids: Vec<String>,
    domestic_model_ids: Vec<String>,
    updated_at: Option<String>,
}

const TEMPLATE_SQL: &str =
    "SELECT overseas_route_id, overseas_backup_route_id, domestic_route_id, \
    failover_mode, overseas_model_ids, domestic_model_ids, updated_at::text AS updated_at \
    FROM llm_hybrid_routing_template WHERE id='default'";

fn template_from_row(row: &sqlx::postgres::PgRow) -> Result<TemplateRow> {
    Ok(TemplateRow {
        overseas_route_id: row.try_get("overseas_route_id").map_err(db)?,
        overseas_backup_route_id: row.try_get("overseas_backup_route_id").map_err(db)?,
        domestic_route_id: row.try_get("domestic_route_id").map_err(db)?,
        failover_mode: row.try_get("failover_mode").map_err(db)?,
        overseas_model_ids: row.try_get("overseas_model_ids").map_err(db)?,
        domestic_model_ids: row.try_get("domestic_model_ids").map_err(db)?,
        updated_at: row.try_get("updated_at").map_err(db)?,
    })
}

fn template_json(t: &TemplateRow) -> Value {
    json!({
        "overseas_route_id": t.overseas_route_id,
        "overseas_backup_route_id": t.overseas_backup_route_id,
        "domestic_route_id": t.domestic_route_id,
        "failover_mode": t.failover_mode,
        "overseas_model_ids": t.overseas_model_ids,
        "domestic_model_ids": t.domestic_model_ids,
        "updated_at": t.updated_at,
    })
}

fn default_template() -> TemplateRow {
    TemplateRow {
        overseas_route_id: None,
        overseas_backup_route_id: None,
        domestic_route_id: None,
        failover_mode: HybridFailoverMode::StrictSingle.as_str().into(),
        overseas_model_ids: Vec::new(),
        domestic_model_ids: Vec::new(),
        updated_at: None,
    }
}

fn opt_uuid(v: &Value, key: &str) -> Result<Option<Option<Uuid>>> {
    match v.get(key) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(s)) => Ok(Some(Some(s.parse().map_err(bad)?))),
        Some(_) => Err(S::BAD_REQUEST),
    }
}

fn model_list(items: &Value) -> Result<Vec<String>> {
    let items = items.as_array().ok_or(S::BAD_REQUEST)?;
    if items.len() > MAX_MODELS {
        return Err(S::BAD_REQUEST);
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let token = item.as_str().ok_or(S::BAD_REQUEST)?.trim();
        if token.is_empty() || token.chars().count() > MAX_TOKEN_LEN {
            return Err(S::BAD_REQUEST);
        }
        if !out.iter().any(|t| t == token) {
            out.push(token.to_string());
        }
    }
    Ok(out)
}

fn opt_model_list(v: &Value, key: &str) -> Result<Option<Vec<String>>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(items) => Ok(Some(model_list(items)?)),
    }
}

fn parse_mode(raw: &str) -> Result<String> {
    Ok(HybridFailoverMode::parse(raw)
        .ok_or(S::BAD_REQUEST)?
        .as_str()
        .into())
}

/// `GET /api/admin/hybrid-routing-template`.
pub(super) async fn get_template(State(c): State<C>) -> Result<Json<Value>> {
    let row = sqlx::query(TEMPLATE_SQL)
        .fetch_optional(&c.pool)
        .await
        .map_err(db)?;
    let template = match row {
        Some(row) => template_from_row(&row)?,
        None => default_template(),
    };
    Ok(Json(template_json(&template)))
}

/// `GET/PUT /api/admin/hybrid-routing-template`.
pub(super) async fn put_template(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    if !v.is_object() {
        return Err(S::BAD_REQUEST);
    }
    let mut tx = c.pool.begin().await.map_err(db)?;
    let row = sqlx::query(TEMPLATE_SQL)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let mut template = match row {
        Some(row) => template_from_row(&row)?,
        None => default_template(),
    };
    if let Some(route) = opt_uuid(&v, "overseas_route_id")? {
        if let Some(id) = route {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM llm_routes WHERE id=$1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            if !exists {
                return Err(S::BAD_REQUEST);
            }
        }
        template.overseas_route_id = route;
    }
    if let Some(route) = opt_uuid(&v, "overseas_backup_route_id")? {
        if let Some(id) = route {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM llm_routes WHERE id=$1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            if !exists {
                return Err(S::BAD_REQUEST);
            }
        }
        template.overseas_backup_route_id = route;
    }
    if let Some(route) = opt_uuid(&v, "domestic_route_id")? {
        if let Some(id) = route {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM llm_routes WHERE id=$1)")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            if !exists {
                return Err(S::BAD_REQUEST);
            }
        }
        template.domestic_route_id = route;
    }
    match v.get("failover_mode") {
        None => {}
        Some(value) => template.failover_mode = parse_mode(value.as_str().ok_or(S::BAD_REQUEST)?)?,
    }
    if let Some(ids) = opt_model_list(&v, "overseas_model_ids")? {
        template.overseas_model_ids = ids;
    }
    if let Some(ids) = opt_model_list(&v, "domestic_model_ids")? {
        template.domestic_model_ids = ids;
    }
    if template.overseas_route_id.is_some()
        && template.overseas_route_id == template.domestic_route_id
    {
        return Err(S::BAD_REQUEST);
    }
    if let Some(backup) = template.overseas_backup_route_id {
        if Some(backup) == template.overseas_route_id || Some(backup) == template.domestic_route_id
        {
            return Err(S::BAD_REQUEST);
        }
    }
    sqlx::query(
        "INSERT INTO llm_hybrid_routing_template
         (id, overseas_route_id, overseas_backup_route_id, domestic_route_id, failover_mode,
          overseas_model_ids, domestic_model_ids, updated_at)
         VALUES ('default',$1,$2,$3,$4,$5,$6,now())
         ON CONFLICT(id) DO UPDATE SET
           overseas_route_id=EXCLUDED.overseas_route_id,
           overseas_backup_route_id=EXCLUDED.overseas_backup_route_id,
           domestic_route_id=EXCLUDED.domestic_route_id,
           failover_mode=EXCLUDED.failover_mode,
           overseas_model_ids=EXCLUDED.overseas_model_ids,
           domestic_model_ids=EXCLUDED.domestic_model_ids,
           updated_at=EXCLUDED.updated_at",
    )
    .bind(template.overseas_route_id)
    .bind(template.overseas_backup_route_id)
    .bind(template.domestic_route_id)
    .bind(&template.failover_mode)
    .bind(&template.overseas_model_ids)
    .bind(&template.domestic_model_ids)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let fresh = sqlx::query(TEMPLATE_SQL)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    let saved = template_from_row(&fresh)?;
    audit(
        &mut tx,
        a.id,
        "write.hybrid_routing_template",
        template_json(&saved),
    )
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(template_json(&saved)))
}

async fn resolve_models(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    group_key: &str,
    tokens: &[String],
) -> Result<Vec<(Uuid, String)>> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, public_model_id FROM llm_model_registry
         WHERE group_key=$1 AND enabled
           AND (public_model_id = ANY($2) OR id::text = ANY($2))
         ORDER BY public_model_id, id",
    )
    .bind(group_key)
    .bind(tokens.to_vec())
    .fetch_all(&mut **tx)
    .await
    .map_err(db)?;
    Ok(rows)
}

/// `POST /api/admin/teams/{team}/apply-hybrid-routing`.
pub(super) async fn apply_hybrid_routing(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(team_id): Path<Uuid>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    if !v.is_object() {
        return Err(S::BAD_REQUEST);
    }
    let mode_override = match v.get("failover_mode") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_mode(value.as_str().ok_or(S::BAD_REQUEST)?)?),
    };
    let overseas_override = match opt_uuid(&v, "overseas_route_id")? {
        Some(Some(id)) => Some(id),
        _ => None,
    };
    let backup_override = match opt_uuid(&v, "overseas_backup_route_id")? {
        Some(Some(id)) => Some(id),
        _ => None,
    };
    let domestic_override = match opt_uuid(&v, "domestic_route_id")? {
        Some(Some(id)) => Some(id),
        _ => None,
    };
    let overseas_list_override = opt_model_list(&v, "overseas_model_ids")?;
    let domestic_list_override = opt_model_list(&v, "domestic_model_ids")?;

    let mut tx = c.pool.begin().await.map_err(db)?;
    management::active(&mut tx, team_id).await?;
    let row = sqlx::query(TEMPLATE_SQL)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let template = match row {
        Some(row) => template_from_row(&row)?,
        None => default_template(),
    };
    let mode = mode_override.unwrap_or(template.failover_mode);
    let failover = mode == HybridFailoverMode::FailoverToBackup.as_str();
    let overseas_route_id = overseas_override
        .or(template.overseas_route_id)
        .ok_or(S::BAD_REQUEST)?;
    let domestic_route_id = domestic_override
        .or(template.domestic_route_id)
        .ok_or(S::BAD_REQUEST)?;
    let overseas_backup_route_id = backup_override.or(template.overseas_backup_route_id);
    if overseas_route_id == domestic_route_id {
        return Err(S::BAD_REQUEST);
    }
    if let Some(backup) = overseas_backup_route_id {
        if backup == overseas_route_id || backup == domestic_route_id {
            return Err(S::BAD_REQUEST);
        }
    }
    let overseas_tokens = overseas_list_override.unwrap_or(template.overseas_model_ids);
    let domestic_tokens = domestic_list_override.unwrap_or(template.domestic_model_ids);

    let overseas_group: String =
        sqlx::query_scalar("SELECT group_key FROM llm_routes WHERE id=$1 AND enabled FOR SHARE")
            .bind(overseas_route_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?;
    let domestic_group: String =
        sqlx::query_scalar("SELECT group_key FROM llm_routes WHERE id=$1 AND enabled FOR SHARE")
            .bind(domestic_route_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?;
    let overseas_backup_group: Option<String> = match (failover, overseas_backup_route_id) {
        (true, Some(route_id)) => Some(
            sqlx::query_scalar(
                "SELECT group_key FROM llm_routes WHERE id=$1 AND enabled FOR SHARE",
            )
            .bind(route_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?,
        ),
        _ => None,
    };

    let overseas_models = resolve_models(&mut tx, &overseas_group, &overseas_tokens).await?;
    let domestic_models = resolve_models(&mut tx, &domestic_group, &domestic_tokens).await?;
    let overseas_ids: Vec<Uuid> = overseas_models.iter().map(|(id, _)| *id).collect();
    let domestic_ids: Vec<Uuid> = domestic_models.iter().map(|(id, _)| *id).collect();
    let mut overseas_public_ids: Vec<String> = Vec::new();
    for (_, public) in &overseas_models {
        if !overseas_public_ids.iter().any(|p| p == public) {
            overseas_public_ids.push(public.clone());
        }
    }
    let mut domestic_public_ids: Vec<String> = Vec::new();
    for (_, public) in &domestic_models {
        if !domestic_public_ids.iter().any(|p| p == public) {
            domestic_public_ids.push(public.clone());
        }
    }
    let mut intended_pairs: Vec<(Uuid, Uuid)> =
        Vec::with_capacity(overseas_ids.len() + domestic_ids.len());
    for id in &overseas_ids {
        intended_pairs.push((overseas_route_id, *id));
    }
    for id in &domestic_ids {
        intended_pairs.push((domestic_route_id, *id));
    }

    let mut grant_routes = vec![overseas_route_id, domestic_route_id];
    if failover {
        if let Some(backup_route_id) = overseas_backup_route_id {
            grant_routes.push(backup_route_id);
        }
    }
    for route_id in grant_routes {
        sqlx::query(
            "INSERT INTO llm_team_route_grants(team_id,route_id,is_exclusive_override,enabled)
             VALUES($1,$2,false,true)
             ON CONFLICT(team_id,route_id) DO UPDATE SET enabled=true",
        )
        .bind(team_id)
        .bind(route_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }

    let overseas_bound = sqlx::query(
        "INSERT INTO llm_model_bindings
           (team_id,route_id,model,group_key,enabled,priority_rank)
         SELECT $1,$2,m,$3,true,1 FROM unnest($4::uuid[]) AS m
         ON CONFLICT(team_id,route_id,model) DO UPDATE SET
           enabled=true,
           group_key=EXCLUDED.group_key,
           priority_rank=1",
    )
    .bind(team_id)
    .bind(overseas_route_id)
    .bind(&overseas_group)
    .bind(&overseas_ids)
    .execute(&mut *tx)
    .await
    .map_err(db)?
    .rows_affected();

    let domestic_bound = sqlx::query(
        "INSERT INTO llm_model_bindings
           (team_id,route_id,model,group_key,enabled,priority_rank)
         SELECT $1,$2,m,$3,true,1 FROM unnest($4::uuid[]) AS m
         ON CONFLICT(team_id,route_id,model) DO UPDATE SET
           enabled=true,
           group_key=EXCLUDED.group_key,
           priority_rank=1",
    )
    .bind(team_id)
    .bind(domestic_route_id)
    .bind(&domestic_group)
    .bind(&domestic_ids)
    .execute(&mut *tx)
    .await
    .map_err(db)?
    .rows_affected();

    let mut backup_bound = 0u64;
    let mut overseas_backup_bound = 0u64;
    let mut cleaned_backup = 0u64;
    let mut backup_bound_models: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut backup_route_keep: Vec<String> = Vec::new();

    if failover {
        // Domestic primary → overseas fallback. Prefer the overseas primary
        // route and fall back to the overseas backup route when the primary
        // group has no matching public model.
        for public_model_id in &domestic_public_ids {
            let backup_model: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM llm_model_registry
                 WHERE group_key=$1 AND public_model_id=$2 AND enabled
                 ORDER BY id LIMIT 1",
            )
            .bind(&overseas_group)
            .bind(public_model_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            if let Some(backup_model) = backup_model {
                let n = sqlx::query(UPSERT_BACKUP_SQL)
                    .bind(team_id)
                    .bind(overseas_route_id)
                    .bind(backup_model)
                    .bind(&overseas_group)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?
                    .rows_affected();
                backup_bound += n;
                backup_bound_models.insert(backup_model);
                intended_pairs.push((overseas_route_id, backup_model));
                continue;
            }
            if let (Some(backup_route), Some(backup_group)) =
                (overseas_backup_route_id, overseas_backup_group.as_deref())
            {
                let backup_model: Option<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM llm_model_registry
                     WHERE group_key=$1 AND public_model_id=$2 AND enabled
                     ORDER BY id LIMIT 1",
                )
                .bind(backup_group)
                .bind(public_model_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
                if let Some(backup_model) = backup_model {
                    let n = sqlx::query(UPSERT_BACKUP_SQL)
                        .bind(team_id)
                        .bind(backup_route)
                        .bind(backup_model)
                        .bind(backup_group)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?
                        .rows_affected();
                    if backup_bound_models.insert(backup_model) {
                        backup_bound += n;
                    }
                    intended_pairs.push((backup_route, backup_model));
                    if !backup_route_keep.iter().any(|p| p == public_model_id) {
                        backup_route_keep.push(public_model_id.clone());
                    }
                }
            }
        }
        // Overseas primary → overseas backup cross-failover for every model in
        // the overseas pool that also exists in the backup group.
        if let (Some(backup_route), Some(backup_group)) =
            (overseas_backup_route_id, overseas_backup_group.as_deref())
        {
            for public_model_id in &overseas_public_ids {
                let backup_model: Option<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM llm_model_registry
                     WHERE group_key=$1 AND public_model_id=$2 AND enabled
                     ORDER BY id LIMIT 1",
                )
                .bind(backup_group)
                .bind(public_model_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
                if let Some(backup_model) = backup_model {
                    let n = sqlx::query(UPSERT_BACKUP_SQL)
                        .bind(team_id)
                        .bind(backup_route)
                        .bind(backup_model)
                        .bind(backup_group)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?
                        .rows_affected();
                    if backup_bound_models.insert(backup_model) {
                        overseas_backup_bound += n;
                    }
                    intended_pairs.push((backup_route, backup_model));
                    if !backup_route_keep.iter().any(|p| p == public_model_id) {
                        backup_route_keep.push(public_model_id.clone());
                    }
                }
            }
            cleaned_backup += sqlx::query(
                "DELETE FROM llm_model_bindings b USING llm_model_registry m
                 WHERE b.team_id=$1 AND b.route_id=$2 AND b.model=m.id
                   AND b.priority_rank >= 2
                   AND NOT (m.public_model_id = ANY($3::text[]))",
            )
            .bind(team_id)
            .bind(backup_route)
            .bind(&backup_route_keep)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        }
        sqlx::query(
            "DELETE FROM llm_model_bindings b USING llm_model_registry m
             WHERE b.team_id=$1 AND b.route_id=$2 AND b.model=m.id
               AND b.priority_rank >= 2
               AND NOT (m.public_model_id = ANY($3::text[]))",
        )
        .bind(team_id)
        .bind(overseas_route_id)
        .bind(&domestic_public_ids)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    } else {
        cleaned_backup += sqlx::query(
            "DELETE FROM llm_model_bindings b USING llm_model_registry m
             WHERE b.team_id=$1 AND b.route_id=$2 AND b.model=m.id
               AND (b.priority_rank >= 2
                 OR (cardinality($3::text[]) > 0 AND m.public_model_id = ANY($3::text[])))",
        )
        .bind(team_id)
        .bind(overseas_route_id)
        .bind(&domestic_public_ids)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if let Some(backup_route) = overseas_backup_route_id {
            cleaned_backup += sqlx::query(
                "DELETE FROM llm_model_bindings
                 WHERE team_id=$1 AND route_id=$2 AND priority_rank >= 2",
            )
            .bind(team_id)
            .bind(backup_route)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        }
    }

    // Sweep hybrid-managed bindings (priority_rank >= 1; manual bindings keep
    // rank 0) that are no longer part of the applied template: stale backups
    // on changed/cleared routes and old primary bindings after switching the
    // overseas route between ZenMux and OpenRouter.
    let (keep_routes, keep_models): (Vec<Uuid>, Vec<Uuid>) = intended_pairs.iter().copied().unzip();
    cleaned_backup += sqlx::query(
        "DELETE FROM llm_model_bindings b
         WHERE b.team_id=$1 AND b.priority_rank >= 1
           AND NOT EXISTS (
             SELECT 1 FROM unnest($2::uuid[], $3::uuid[]) AS keep(route_id, model_id)
             WHERE keep.route_id = b.route_id AND keep.model_id = b.model
           )",
    )
    .bind(team_id)
    .bind(&keep_routes)
    .bind(&keep_models)
    .execute(&mut *tx)
    .await
    .map_err(db)?
    .rows_affected();

    sqlx::query(
        "INSERT INTO team_llm_policies(team_id, hybrid_failover_mode, updated_at)
         VALUES($1,$2,now())
         ON CONFLICT(team_id) DO UPDATE SET
           hybrid_failover_mode=EXCLUDED.hybrid_failover_mode,
           updated_at=now()",
    )
    .bind(team_id)
    .bind(&mode)
    .execute(&mut *tx)
    .await
    .map_err(db)?;

    let target = json!({
        "team_id": team_id,
        "overseas_route_id": overseas_route_id,
        "overseas_backup_route_id": overseas_backup_route_id,
        "domestic_route_id": domestic_route_id,
        "failover_mode": mode,
        "overseas_bound_count": overseas_bound,
        "domestic_bound_count": domestic_bound,
        "backup_bound_count": backup_bound,
        "overseas_backup_bound_count": overseas_backup_bound,
        "cleaned_backup_bindings": cleaned_backup,
        "overseas_model_ids": overseas_tokens,
        "domestic_model_ids": domestic_tokens,
    });
    audit(&mut tx, a.id, "apply_hybrid_routing", target.clone())
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(target))
}
