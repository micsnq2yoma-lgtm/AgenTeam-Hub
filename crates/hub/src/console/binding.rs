//! Atomic one-click route binding: opens the team's route grant and binds the
//! requested (or all enabled) registry models for the route's group in a single
//! transaction.

use super::*;

/// `POST /api/admin/teams/{team}/bind-route`.
///
/// Body: `{ route_id, model_ids?, bind_all_enabled_models?, is_exclusive_override? }`.
pub(super) async fn bind_route(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(team_id): Path<Uuid>,
    Json(v): Json<Value>,
) -> Result<Json<Value>> {
    if !v.is_object() {
        return Err(S::BAD_REQUEST);
    }
    let route_id = admin::uuid(&v, "route_id")?;
    let model_ids: Option<Vec<Uuid>> = match &v["model_ids"] {
        Value::Null => None,
        Value::Array(items) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                let id: Uuid = item.as_str().ok_or(S::BAD_REQUEST)?.parse().map_err(bad)?;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            Some(ids)
        }
        _ => return Err(S::BAD_REQUEST),
    };
    let bind_all = match &v["bind_all_enabled_models"] {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        _ => return Err(S::BAD_REQUEST),
    };
    let exclusive = match &v["is_exclusive_override"] {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        _ => return Err(S::BAD_REQUEST),
    };
    // Explicit `true` binds every enabled model of the group; an explicit
    // `false` binds only `model_ids`; when omitted, a missing `model_ids`
    // means "all enabled" and a provided list means that subset.
    let bind_all = match bind_all {
        Some(all) => all,
        None => model_ids.is_none(),
    };

    let mut tx = c.pool.begin().await.map_err(db)?;
    management::active(&mut tx, team_id).await?;
    let group_key: String =
        sqlx::query_scalar("SELECT group_key FROM llm_routes WHERE id=$1 AND enabled FOR SHARE")
            .bind(route_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?;

    let selected: Vec<Uuid> = if bind_all {
        sqlx::query_scalar(
            "SELECT id FROM llm_model_registry
 WHERE group_key=$1 AND enabled ORDER BY id",
        )
        .bind(&group_key)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?
    } else {
        let ids = model_ids.unwrap_or_default();
        if !ids.is_empty() {
            let found: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM llm_model_registry WHERE group_key=$1 AND id=ANY($2)",
            )
            .bind(&group_key)
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            // Any model outside the route's group (or unknown) rejects the
            // whole request before any write becomes visible.
            if ids.iter().any(|id| !found.contains(id)) {
                return Err(S::BAD_REQUEST);
            }
        }
        ids
    };

    sqlx::query(
        "INSERT INTO llm_team_route_grants(team_id,route_id,is_exclusive_override,enabled)
 VALUES($1,$2,COALESCE($3,false),true)
 ON CONFLICT(team_id,route_id) DO UPDATE SET
   enabled=true,
   is_exclusive_override=COALESCE($3,llm_team_route_grants.is_exclusive_override)",
    )
    .bind(team_id)
    .bind(route_id)
    .bind(exclusive)
    .execute(&mut *tx)
    .await
    .map_err(db)?;

    let inserted = sqlx::query(
        "INSERT INTO llm_model_bindings(team_id,route_id,model,group_key,enabled)
 SELECT $1,$2,m,$3,true FROM unnest($4::uuid[]) AS m
 ON CONFLICT(team_id,route_id,model) DO UPDATE SET
   enabled=true,
   group_key=EXCLUDED.group_key",
    )
    .bind(team_id)
    .bind(route_id)
    .bind(&group_key)
    .bind(&selected)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let bound_models_count = inserted.rows_affected() as i64;

    let target = json!({
        "team_id": team_id,
        "route_id": route_id,
        "group_key": group_key,
        "is_exclusive_override": exclusive,
        "bound_models_count": bound_models_count,
    });
    audit(&mut tx, a.id, "bind_route", target)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(json!({
        "team_id": team_id,
        "route_id": route_id,
        "group_key": group_key,
        "grant_enabled": true,
        "bound_models_count": bound_models_count,
    })))
}
