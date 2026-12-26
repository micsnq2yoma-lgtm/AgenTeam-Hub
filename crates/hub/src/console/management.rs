//! Desktop-independent console administration. Only explicit projections leave SQL.
use super::*;
use crate::{identity::Identifier, teams::*};
use axum::routing::{delete, patch};
use chrono::{DateTime, Utc};
use serde::Deserialize;

#[path = "deletion.rs"]
mod deletion;
pub(super) fn routes() -> Router<C> {
    Router::new()
        .route(
            "/api/admin/teams/{team}/deletion-preview",
            get(deletion::preview),
        )
        .route(
            "/api/admin/teams/{team}/delete",
            axum::routing::post(deletion::remove),
        )
        .route("/api/admin/teams", get(teams).post(add_team))
        .route("/api/admin/teams/{team}", patch(edit_team))
        .route("/api/admin/teams/{team}/codes", get(codes).post(issue))
        .route("/api/admin/teams/{team}/codes/{id}", delete(revoke))
        .route("/api/admin/teams/{team}/members", post(add_member))
        .route(
            "/api/admin/teams/{team}/members/{user}",
            patch(edit_member).delete(remove_member),
        )
        .route("/api/admin/invites", get(invites).delete(revoke_invite))
        .route(
            "/api/admin/console-accounts",
            get(accounts).post(add_account),
        )
        .route("/api/admin/console-accounts/{id}", patch(edit_account))
        .route("/api/admin/skills", get(skills))
        .route("/api/admin/skills/{name}", patch(edit_skill))
        .route("/api/admin/publisher-tokens", get(tokens).post(issue_token))
        .route("/api/admin/publisher-tokens/{id}", delete(revoke_token))
        .route("/api/admin/audit-logs", get(logs))
}

type Tx = sqlx::Transaction<'static, sqlx::Postgres>;
type Reply = Result<Json<Value>>;
type List = Result<Json<Vec<Value>>>;

async fn finish(mut tx: Tx, a: Actor, action: &str, target: Value) -> Reply {
    audit(&mut tx, a.id, action, target.clone())
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(target))
}
fn one(n: sqlx::postgres::PgQueryResult) -> Result<()> {
    if n.rows_affected() == 1 {
        Ok(())
    } else {
        Err(S::NOT_FOUND)
    }
}

pub(super) async fn active(tx: &mut Tx, t: Uuid) -> Result<()> {
    sqlx::query("SELECT id FROM teams WHERE id=$1 AND archived_at IS NULL FOR UPDATE")
        .bind(t)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .ok_or(S::NOT_FOUND)?;
    Ok(())
}
fn write_error(e: sqlx::Error) -> S {
    if e.as_database_error()
        .is_some_and(|d| d.is_unique_violation())
    {
        S::CONFLICT
    } else {
        S::BAD_REQUEST
    }
}

#[derive(Deserialize)]
struct Filters {
    include_archived: Option<bool>,
    include_deleted: Option<bool>,
    limit: Option<i64>,
}

async fn teams(State(c): State<C>, Query(q): Query<Filters>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (
 SELECT t.id,t.name,t.slug,t.icon_mode,t.icon_preset,t.speech_daily_minutes,t.speech_monthly_minutes,t.archived_at,t.deleted_at,t.deleted_by,t.created_at,
 (SELECT count(*) FROM team_memberships m JOIN users u ON u.id=m.user_id WHERE m.team_id=t.id AND u.disabled_at IS NULL) member_count
 FROM teams t WHERE CASE WHEN $2 THEN t.deleted_at IS NOT NULL ELSE t.deleted_at IS NULL AND ($1 OR t.archived_at IS NULL) END ORDER BY t.created_at,t.id) x").bind(q.include_archived.unwrap_or(false)).bind(q.include_deleted.unwrap_or(false)).fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamInput {
    slug: Option<String>,
    name: Option<String>,
    speech_daily_minutes: Option<i32>,
    speech_monthly_minutes: Option<i32>,
    archived: Option<bool>,
}

async fn add_team(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<TeamInput>,
) -> Reply {
    let slug = v
        .slug
        .filter(|s| valid_team_slug(s))
        .ok_or(S::BAD_REQUEST)?;
    let name = v
        .name
        .filter(|s| valid_team_name(s))
        .ok_or(S::BAD_REQUEST)?;
    if v.archived.is_some() {
        return Err(S::BAD_REQUEST);
    }
    let id = Uuid::new_v4();
    let mut tx = c.pool.begin().await.map_err(db)?;
    sqlx::query("INSERT INTO teams(id,slug,name,speech_daily_minutes,speech_monthly_minutes) VALUES($1,$2,$3,$4,$5)")
 .bind(id).bind(slug).bind(name.trim()).bind(v.speech_daily_minutes.unwrap_or_default()).bind(v.speech_monthly_minutes.unwrap_or_default()).execute(&mut *tx).await.map_err(write_error)?;
    finish(tx, a, "team.create", json!({"id":id})).await
}

async fn edit_team(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(t): Path<Uuid>,
    Json(v): Json<TeamInput>,
) -> Reply {
    if v.slug.is_some() || v.name.as_ref().is_some_and(|n| !valid_team_name(n)) {
        return Err(S::BAD_REQUEST);
    }
    let mut tx = c.pool.begin().await.map_err(db)?;
    one(sqlx::query("UPDATE teams SET name=coalesce($2,name),speech_daily_minutes=coalesce($3,speech_daily_minutes),speech_monthly_minutes=coalesce($4,speech_monthly_minutes),
 archived_at=CASE $5::boolean WHEN true THEN coalesce(archived_at,now()) WHEN false THEN NULL ELSE archived_at END WHERE id=$1 AND deleted_at IS NULL")
 .bind(t).bind(v.name.as_deref().map(str::trim)).bind(v.speech_daily_minutes).bind(v.speech_monthly_minutes).bind(v.archived).execute(&mut *tx).await.map_err(write_error)?)?;
    if v.archived == Some(true) {
        sqlx::query(
            "DELETE FROM console_sessions WHERE account_id IN (
                SELECT id FROM console_accounts WHERE team_id=$1 AND role='org_viewer'
            )",
        )
        .bind(t)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    finish(tx, a, "team.update", json!({"id":t,"archived":v.archived})).await
}

async fn codes(State(c): State<C>, Path(t): Path<Uuid>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (SELECT id,team_id,code_prefix,max_uses,uses_count,note,expires_at,created_at,revoked_at FROM team_join_codes WHERE team_id=$1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND deleted_at IS NULL) ORDER BY created_at DESC)x").bind(t).fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeInput {
    max_uses: Option<i32>,
    expires_in_hours: Option<i32>,
    expires_at: Option<DateTime<Utc>>,
    note: Option<String>,
    #[serde(default)]
    rotate: bool,
}

async fn issue(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(t): Path<Uuid>,
    Json(v): Json<CodeInput>,
) -> Result<Response> {
    let Some(pepper) = c.pepper.as_deref().filter(|p| p.len() >= 32) else {
        return Ok((S::SERVICE_UNAVAILABLE, "team_code_pepper_unavailable").into_response());
    };
    if v.expires_in_hours.is_some_and(|h| h <= 0)
        || (v.expires_in_hours.is_some() && v.expires_at.is_some())
        || v.expires_at.is_some_and(|t| t <= Utc::now())
    {
        return Err(S::BAD_REQUEST);
    }
    let code = generate_team_code();
    let normalized = normalize_team_code(&code).ok_or(S::INTERNAL_SERVER_ERROR)?;
    let id = Uuid::new_v4();
    let mut tx = c.pool.begin().await.map_err(db)?;
    active(&mut tx, t).await?;
    if v.rotate {
        sqlx::query(
            "UPDATE team_join_codes SET revoked_at=now() WHERE team_id=$1 AND revoked_at IS NULL",
        )
        .bind(t)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    let mut row:Value=sqlx::query_scalar("WITH x AS (INSERT INTO team_join_codes(id,team_id,code_prefix,code_hash,max_uses,note,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,coalesce($7::timestamptz,now()+make_interval(hours=>$8))) RETURNING id,team_id,code_prefix,max_uses,uses_count,note,expires_at,created_at,revoked_at) SELECT to_jsonb(x) FROM x")
 .bind(id).bind(t).bind(team_code_prefix(&normalized)).bind(hash_team_code(pepper,&normalized)).bind(v.max_uses).bind(v.note).bind(v.expires_at).bind(v.expires_in_hours).fetch_one(&mut *tx).await.map_err(write_error)?;
    let _ = finish(
        tx,
        a,
        "code.issue",
        json!({"id":id,"team_id":t,"rotate":v.rotate}),
    )
    .await?;
    row["code"] = json!(code);
    Ok(Json(row).into_response())
}

async fn revoke(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path((t, id)): Path<(Uuid, Uuid)>,
) -> Result<S> {
    let mut tx = c.pool.begin().await.map_err(db)?;
    one(sqlx::query("UPDATE team_join_codes SET revoked_at=now() WHERE team_id=$1 AND id=$2 AND revoked_at IS NULL").bind(t).bind(id).execute(&mut *tx).await.map_err(db)?)?;
    let _ = finish(tx, a, "code.revoke", json!({"id":id,"team_id":t})).await?;
    Ok(S::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddMember {
    identifier: String,
    role: Option<String>,
    member_note: Option<String>,
    invite_if_unregistered: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditMember {
    role: Option<String>,
    member_note: Option<String>,
    gateway_disabled: Option<bool>,
}

// All three mutations lock the team before checking owners, including POST upserts.
async fn protect_owner(tx: &mut Tx, t: Uuid, u: Uuid) -> Result<()> {
    // Also lock the owner rows: self-service leave takes a membership lock.
    let owners:Vec<Uuid>=sqlx::query_scalar("SELECT user_id FROM team_memberships WHERE team_id=$1 AND role='owner' ORDER BY user_id FOR UPDATE")
        .bind(t).fetch_all(&mut **tx).await.map_err(db)?;
    if owners == [u] {
        return Err(S::CONFLICT);
    }
    Ok(())
}

async fn add_member(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(t): Path<Uuid>,
    Json(v): Json<AddMember>,
) -> Reply {
    let id = Identifier::parse_any(&v.identifier).map_err(bad)?;
    let kind = id.kind().as_str();
    if !matches!(v.role.as_deref(), None | Some("owner" | "admin" | "member"))
        || v.member_note
            .as_ref()
            .is_some_and(|s| s.chars().count() > 128)
    {
        return Err(S::BAD_REQUEST);
    }
    let mut tx = c.pool.begin().await.map_err(db)?;
    // Same lock as PgStore's first login, including when there is no invite yet.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || ':' || $2, 0))")
        .bind(kind)
        .bind(id.value())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    active(&mut tx, t).await?;
    let user: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM identities WHERE kind=$1 AND value=$2 AND verified",
    )
    .bind(kind)
    .bind(id.value())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    if let Some(u) = user {
        if v.role.as_deref().is_some_and(|r| r != "owner") {
            protect_owner(&mut tx, t, u).await?;
        }
        sqlx::query("INSERT INTO team_memberships(team_id,user_id,role,member_note) VALUES($1,$2,coalesce($3,'member'),$4)
 ON CONFLICT(team_id,user_id) DO UPDATE SET role=coalesce($3,team_memberships.role),member_note=coalesce($4,team_memberships.member_note)")
 .bind(t).bind(u).bind(&v.role).bind(v.member_note).execute(&mut *tx).await.map_err(write_error)?;
        let out = finish(
            tx,
            a,
            "member.add",
            json!({"status":"added","team_id":t,"user_id":u}),
        )
        .await?;
        if let Some(g) = c.gateway.as_ref().filter(|_| v.role.is_some()) {
            g.runtime().cancel_member(t, u);
        }
        Ok(out)
    } else {
        if v.invite_if_unregistered == Some(false) {
            return Err(S::NOT_FOUND);
        }
        let n=sqlx::query("INSERT INTO invites(kind,value,note,team_id,created_at) VALUES($1,$2,$3,$4,now())
 ON CONFLICT(kind,value) DO UPDATE SET note=excluded.note,team_id=$4,created_at=now(),revoked_at=NULL,used_at=NULL,used_by=NULL
 WHERE invites.team_id=$4 OR invites.revoked_at IS NOT NULL OR invites.used_at IS NOT NULL")
 .bind(kind).bind(id.value()).bind(v.member_note).bind(t).execute(&mut *tx).await.map_err(db)?;
        if n.rows_affected() != 1 {
            return Err(S::CONFLICT);
        }
        finish(
            tx,
            a,
            "member.invite",
            json!({"status":"invited","team_id":t,"role":"member"}),
        )
        .await
    }
}

async fn edit_member(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path((t, u)): Path<(Uuid, Uuid)>,
    Json(v): Json<EditMember>,
) -> Reply {
    let mut tx = c.pool.begin().await.map_err(db)?;
    active(&mut tx, t).await?;
    if v.role.as_deref().is_some_and(|r| r != "owner") {
        protect_owner(&mut tx, t, u).await?;
    }
    one(sqlx::query("UPDATE team_memberships SET role=coalesce($3,role),member_note=coalesce($4,member_note),gateway_disabled=coalesce($5,gateway_disabled) WHERE team_id=$1 AND user_id=$2")
 .bind(t).bind(u).bind(&v.role).bind(v.member_note).bind(v.gateway_disabled).execute(&mut *tx).await.map_err(write_error)?)?;
    let out = finish(
        tx,
        a,
        "member.update",
        json!({"team_id":t,"user_id":u,"gateway_disabled":v.gateway_disabled,"role":v.role}),
    )
    .await?;
    if let Some(g) = &c.gateway {
        if v.gateway_disabled == Some(true) || v.role.is_some() {
            g.runtime().cancel_member(t, u);
        }
    }
    Ok(out)
}

async fn remove_member(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path((t, u)): Path<(Uuid, Uuid)>,
) -> Result<S> {
    let mut tx = c.pool.begin().await.map_err(db)?;
    active(&mut tx, t).await?;
    protect_owner(&mut tx, t, u).await?;
    if !crate::store::postgres::remove_team_member_tx(&mut tx, t, u)
        .await
        .map_err(db)?
    {
        return Err(S::NOT_FOUND);
    }
    let _ = finish(tx, a, "member.remove", json!({"team_id":t,"user_id":u})).await?;
    if let Some(g) = &c.gateway {
        g.runtime().cancel_member(t, u);
    }
    Ok(S::NO_CONTENT)
}

async fn invites(State(c): State<C>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (SELECT kind,value AS identifier,team_id,note,created_at,used_at,revoked_at FROM invites ORDER BY created_at DESC)x").fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
struct InviteKey {
    identifier: String,
}

async fn revoke_invite(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<InviteKey>,
) -> Result<S> {
    let id = Identifier::parse_any(&v.identifier).map_err(bad)?;
    let mut tx = c.pool.begin().await.map_err(db)?;
    one(sqlx::query("UPDATE invites SET revoked_at=now() WHERE kind=$1 AND value=$2 AND used_at IS NULL AND revoked_at IS NULL").bind(id.kind().as_str()).bind(id.value()).execute(&mut *tx).await.map_err(db)?)?;
    let _ = finish(tx, a, "invite.revoke", json!({"kind":id.kind().as_str()})).await?;
    Ok(S::NO_CONTENT)
}

// 0015 has no account timestamp. Both provisioning paths log creation in
// the same transaction; leave it null for any untracked legacy row.
async fn accounts(State(c): State<C>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (SELECT id,username,role,team_id,status,locked_until,
 (SELECT min(created_at) FROM console_audit_log l WHERE (l.action='cli.create' AND l.actor=a.id)
 OR (l.action='account.create' AND l.target->>'id'=a.id::text)) AS created_at FROM console_accounts a WHERE team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=a.team_id AND deleted_at IS NULL) ORDER BY username)x").fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewAccount {
    username: String,
    password: String,
    team_id: Uuid,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountPatch {
    status: Option<String>,
    password: Option<String>,
    #[serde(default)]
    unlock: bool,
}

async fn hash(name: String, password: String) -> Result<Option<String>> {
    tokio::task::spawn_blocking(move || password_hash(&name, &password).ok())
        .await
        .map_err(db)
}
fn weak() -> Response {
    (S::BAD_REQUEST,Json(json!({"code":"strong_password_required","min":16,"max":256,"requires":["letter","digit","symbol","exclude_username"]}))).into_response()
}

async fn add_account(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<NewAccount>,
) -> Result<Response> {
    if v.role.as_deref().is_some_and(|r| r != "org_viewer") {
        return Err(S::FORBIDDEN);
    }
    let name = v.username.trim();
    let Some(hash) = hash(name.to_owned(), v.password).await? else {
        return Ok(weak());
    };
    let mut tx = c.pool.begin().await.map_err(db)?;
    active(&mut tx, v.team_id).await?;
    let id = Uuid::new_v4();
    insert_account(&mut tx, id, name, Some(v.team_id), &hash)
        .await
        .map_err(write_error)?;
    Ok(finish(
        tx,
        a,
        "account.create",
        json!({"id":id,"team_id":v.team_id}),
    )
    .await?
    .into_response())
}

async fn edit_account(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
    Json(v): Json<AccountPatch>,
) -> Result<Response> {
    let mut tx = c.pool.begin().await.map_err(db)?;
    if let Some(team) = sqlx::query_scalar::<_, Uuid>(
        "SELECT team_id FROM console_accounts WHERE id=$1 AND team_id IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    {
        active(&mut tx, team).await?;
    }
    let (name, role): (String, String) =
        sqlx::query_as("SELECT username,role FROM console_accounts WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(S::NOT_FOUND)?;
    if role != "org_viewer" {
        return Err(S::FORBIDDEN);
    }
    let reset = v.password.is_some();
    let password = if let Some(p) = v.password {
        let Some(h) = hash(name, p).await? else {
            return Ok(weak());
        };
        Some(h)
    } else {
        None
    };
    sqlx::query("UPDATE console_accounts SET status=coalesce($2,status),password_hash=coalesce($3,password_hash),
 failed_attempts=CASE WHEN $4 THEN 0 ELSE failed_attempts END,locked_until=CASE WHEN $4 THEN NULL ELSE locked_until END WHERE id=$1 AND role='org_viewer'")
 .bind(id).bind(&v.status).bind(password).bind(v.unlock||reset).execute(&mut *tx).await.map_err(write_error)?;
    if reset || v.status.as_deref() == Some("disabled") {
        sqlx::query("DELETE FROM console_sessions WHERE account_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    Ok(finish(
        tx,
        a,
        "account.update",
        json!({"id":id,"status":v.status,"reset":reset,"unlock":v.unlock}),
    )
    .await?
    .into_response())
}

async fn skills(State(c): State<C>) -> List {
    Ok(Json(sqlx::query_scalar("WITH installs AS (SELECT ds.skill_name,ds.version,count(*) devices FROM device_skills ds JOIN devices d ON d.id=ds.device_id WHERE d.revoked_at IS NULL GROUP BY ds.skill_name,ds.version)
 SELECT to_jsonb(x) FROM (SELECT s.name,s.description,s.policy,s.team_id,s.visibility,
 (SELECT version FROM skill_versions WHERE skill_name=s.name AND yanked_at IS NULL ORDER BY seq DESC LIMIT 1) current_version,
 (SELECT coalesce(sum(devices),0) FROM installs WHERE skill_name=s.name) install_count,
 (SELECT coalesce(jsonb_agg(jsonb_build_object('version',v.version,'yanked',v.yanked_at IS NOT NULL,'reason',v.yank_reason,'published_at',v.published_at,'install_count',coalesce(i.devices,0)) ORDER BY v.seq DESC),'[]') FROM skill_versions v LEFT JOIN installs i USING(skill_name,version) WHERE v.skill_name=s.name) versions
 FROM skills s WHERE visibility='public' OR EXISTS(SELECT FROM teams WHERE id=s.team_id AND archived_at IS NULL) ORDER BY s.name)x").fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillPatch {
    policy: Option<String>,
    version: Option<String>,
    yank: Option<bool>,
    reason: Option<String>,
}

async fn edit_skill(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(name): Path<String>,
    Json(v): Json<SkillPatch>,
) -> Reply {
    let mut tx = c.pool.begin().await.map_err(db)?;
    if let Some(team) = sqlx::query_scalar::<_, Uuid>(
        "SELECT team_id FROM skills WHERE name=$1 AND visibility='team'",
    )
    .bind(&name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    {
        active(&mut tx, team).await?;
    }
    if v.version.is_some() != v.yank.is_some() || (v.policy.is_none() && v.yank.is_none()) {
        return Err(S::BAD_REQUEST);
    }
    if let Some(policy) = &v.policy {
        one(sqlx::query("UPDATE skills SET policy=$2 WHERE name=$1")
            .bind(&name)
            .bind(policy)
            .execute(&mut *tx)
            .await
            .map_err(write_error)?)?;
    }
    if let Some(yank) = v.yank {
        if yank && v.reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
            return Err(S::BAD_REQUEST);
        }
        one(sqlx::query("UPDATE skill_versions SET yanked_at=CASE WHEN $3 THEN now() END,yank_reason=CASE WHEN $3 THEN $4::text END WHERE skill_name=$1 AND version=$2")
 .bind(&name).bind(&v.version).bind(yank).bind(v.reason).execute(&mut *tx).await.map_err(db)?)?;
    }
    finish(
        tx,
        a,
        "skill.update",
        json!({"name":name,"policy":v.policy,"version":v.version,"yank":v.yank}),
    )
    .await
}

async fn tokens(State(c): State<C>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (SELECT id,note,allowed_team_id AS team_id,allow_public,created_at,revoked_at FROM publisher_tokens ORDER BY created_at DESC)x").fetch_all(&c.pool).await.map_err(db)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publisher {
    note: String,
    team_id: Option<Uuid>,
    team_slug: Option<String>,
    #[serde(default)]
    allow_public: bool,
}

async fn issue_token(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Json(v): Json<Publisher>,
) -> Reply {
    let mut tx = c.pool.begin().await.map_err(db)?;
    let team = match (v.team_id, v.team_slug) {
        (Some(_), Some(_)) => return Err(S::BAD_REQUEST),
        (None, Some(slug)) => Some(
            sqlx::query_scalar("SELECT id FROM teams WHERE slug=$1")
                .bind(slug)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or(S::NOT_FOUND)?,
        ),
        (t, None) => t,
    };
    if let Some(t) = team {
        active(&mut tx, t).await?;
    } else if !v.allow_public {
        return Err(S::BAD_REQUEST);
    }
    let id = Uuid::new_v4();
    let token = random_token(crate::skills::PUBLISHER_TOKEN_PREFIX);
    sqlx::query("INSERT INTO publisher_tokens(id,note,allowed_team_id,allow_public,token_hash,created_at) VALUES($1,$2,$3,$4,$5,now())")
 .bind(id).bind(v.note).bind(team).bind(v.allow_public).bind(token_digest(&token)).execute(&mut *tx).await.map_err(db)?;
    let Json(mut out) = finish(
        tx,
        a,
        "publisher.issue",
        json!({"id":id,"team_id":team,"allow_public":v.allow_public}),
    )
    .await?;
    out["token"] = json!(token);
    Ok(Json(out))
}

async fn revoke_token(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(id): Path<Uuid>,
) -> Result<S> {
    let mut tx = c.pool.begin().await.map_err(db)?;
    one(sqlx::query(
        "UPDATE publisher_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db)?)?;
    let _ = finish(tx, a, "publisher.revoke", json!({"id":id})).await?;
    Ok(S::NO_CONTENT)
}

async fn logs(State(c): State<C>, Query(q): Query<Filters>) -> List {
    Ok(Json(sqlx::query_scalar("SELECT to_jsonb(x) FROM (SELECT a.username,l.action,l.target,l.created_at FROM console_audit_log l LEFT JOIN console_accounts a ON a.id=l.actor ORDER BY l.created_at DESC,l.id DESC LIMIT $1)x").bind(q.limit.unwrap_or(100).clamp(1,500)).fetch_all(&c.pool).await.map_err(db)?))
}
