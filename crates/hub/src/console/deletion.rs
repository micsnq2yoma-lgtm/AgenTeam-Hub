use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirmation {
    confirm_slug: String,
    expected_preview: Option<Value>,
}

async fn impact(tx: &mut Tx, t: Uuid) -> Reply {
    let row:Value=sqlx::query_scalar("SELECT to_jsonb(x) FROM (
 SELECT id,slug,name,archived_at,deleted_at,deleted_by,id=$2 AS protected,
 CASE WHEN deleted_at IS NOT NULL THEN 'deleted' WHEN archived_at IS NOT NULL THEN 'archived' ELSE 'active' END status,
 (SELECT count(*) FROM team_memberships WHERE team_id=$1) member_count,
 (SELECT count(*) FROM console_accounts WHERE team_id=$1) viewer_count,
 (SELECT count(*) FROM invites WHERE team_id=$1 AND used_at IS NULL AND revoked_at IS NULL) invite_count,
 (SELECT count(*) FROM team_join_codes WHERE team_id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) AND (max_uses IS NULL OR uses_count<max_uses)) join_code_count,
 (SELECT count(*) FROM publisher_tokens WHERE allowed_team_id=$1 AND revoked_at IS NULL) publisher_count,
 (SELECT count(*) FROM skills WHERE team_id=$1 AND visibility='team') skill_count,
 (SELECT count(*) FROM org_team_bundles WHERE team_id=$1 AND status<>'deleted') bundle_count,
 (SELECT count(*) FROM llm_intents WHERE team_id=$1 AND status='pending_reconcile') pending_reconcile
 FROM teams WHERE id=$1) x").bind(t).bind(FOUNDERS_TEAM_ID).fetch_optional(&mut **tx).await.map_err(db)?.ok_or(S::NOT_FOUND)?;
    Ok(Json(row))
}

pub(super) async fn preview(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(t): Path<Uuid>,
) -> Reply {
    a.admin()?;
    let mut tx = c.pool.begin().await.map_err(db)?;
    impact(&mut tx, t).await
}

pub(super) async fn remove(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(t): Path<Uuid>,
    Json(v): Json<Confirmation>,
) -> Reply {
    a.admin()?;
    let mut tx = c.pool.begin().await.map_err(db)?;
    let slug: String = sqlx::query_scalar("SELECT slug FROM teams WHERE id=$1 FOR UPDATE")
        .bind(t)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(S::NOT_FOUND)?;
    if t == FOUNDERS_TEAM_ID {
        return Err(S::CONFLICT);
    }
    if slug != v.confirm_slug {
        return Err(S::UNPROCESSABLE_ENTITY);
    }
    sqlx::query("SELECT a.id FROM console_accounts a JOIN console_sessions s ON s.account_id=a.id WHERE a.id=$1 AND a.role='super_admin' AND a.status='active' AND s.digest=$2 AND s.expires_at>now() FOR SHARE").bind(a.id).bind(&a.digest).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(S::UNAUTHORIZED)?;
    let Json(before) = impact(&mut tx, t).await?;
    if before["deleted_at"].is_null() {
        if v.expected_preview.is_some_and(|p| p != before) {
            return Err(S::CONFLICT);
        }
        sqlx::query("UPDATE teams SET archived_at=coalesce(archived_at,now()),deleted_at=now(),deleted_by=$2,icon_mode='none',icon_preset=NULL,icon_sha256=NULL,icon_content_type=NULL WHERE id=$1").bind(t).bind(a.id).execute(&mut *tx).await.map_err(db)?;
        for sql in [
            "UPDATE team_join_codes SET revoked_at=now() WHERE team_id=$1 AND revoked_at IS NULL",
            "UPDATE invites SET revoked_at=now() WHERE team_id=$1 AND revoked_at IS NULL AND used_at IS NULL",
            "UPDATE publisher_tokens SET revoked_at=now() WHERE allowed_team_id=$1 AND revoked_at IS NULL",
            "UPDATE console_accounts SET status='disabled' WHERE team_id=$1 AND role='org_viewer'",
            "DELETE FROM console_sessions WHERE account_id IN (SELECT id FROM console_accounts WHERE team_id=$1)",
            "DELETE FROM team_icon_assets WHERE team_id=$1",
            "UPDATE llm_team_route_grants SET enabled=false WHERE team_id=$1",
            "UPDATE llm_model_bindings SET enabled=false WHERE team_id=$1",
            "UPDATE team_llm_upstreams SET enabled=false WHERE team_id=$1",
            "UPDATE team_llm_models SET enabled=false WHERE team_id=$1",
        ] {
            sqlx::query(sql).bind(t).execute(&mut *tx).await.map_err(db)?;
        }
        // M15 publishes committed member changes to all gateway listeners.
        let users: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE team_memberships SET gateway_disabled=true WHERE team_id=$1 RETURNING user_id",
        )
        .bind(t)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        audit(
            &mut tx,
            a.id,
            "team.delete",
            json!({"id":t,"slug":slug,"before":before,"request_id":Uuid::new_v4()}),
        )
        .await
        .map_err(db)?;
        let result = tombstone(&mut tx, t).await?;
        tx.commit().await.map_err(db)?;
        if let Some(g) = &c.gateway {
            for u in users {
                g.runtime().cancel_member(t, u)
            }
        }
        return Ok(result);
    }
    tombstone(&mut tx, t).await
}

async fn tombstone(tx: &mut Tx, t: Uuid) -> Reply {
    Ok(Json(sqlx::query_scalar("SELECT jsonb_build_object('id',id,'slug',slug,'deleted_at',deleted_at,'deleted_by',deleted_by) FROM teams WHERE id=$1").bind(t).fetch_one(&mut **tx).await.map_err(db)?))
}
