//! Live FX admin endpoints: read the current rate, force an online refresh,
//! and explicitly re-price USD model billing cards at the live rate.

use super::*;
use crate::fx as live_fx;
use chrono::{DateTime, NaiveDate, Utc};
use std::time::Duration;

fn rate_obj(
    origin: &str,
    stale: bool,
    micro: Option<i64>,
    fx_date: Option<NaiveDate>,
    source: Option<&str>,
    fetched_at: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "currency": live_fx::CURRENCY_USD,
        "cny_micro_per_unit": micro,
        "rate": micro.map(live_fx::rate_number),
        "fx_date": fx_date,
        "source": source,
        "fetched_at": fetched_at,
        "stale": stale,
        "origin": origin,
    })
}

/// `GET /api/admin/fx/live` — never touches the network.
pub(super) async fn live(State(c): State<C>) -> Result<Json<Value>> {
    let today = live_fx::shanghai_today();
    if let Some(row) = live_fx::latest_daily(&c.pool, today, live_fx::CURRENCY_USD)
        .await
        .map_err(db)?
    {
        let stale = row.fx_date != today;
        return Ok(Json(rate_obj(
            "daily",
            stale,
            Some(row.cny_micro_per_unit),
            Some(row.fx_date),
            Some(&row.source),
            Some(row.fetched_at),
        )));
    }
    if let Some((month, micro)) = live_fx::latest_monthly(&c.pool, today, live_fx::CURRENCY_USD)
        .await
        .map_err(db)?
    {
        return Ok(Json(rate_obj(
            "monthly",
            true,
            Some(micro),
            Some(month),
            Some("monthly"),
            None,
        )));
    }
    Ok(Json(rate_obj("none", true, None, None, None, None)))
}

/// `POST /api/admin/fx/refresh` — fetches the live rate now and persists it.
pub(super) async fn refresh(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
) -> Result<Json<Value>> {
    let row = live_fx::refresh_and_store(&c.pool, live_fx::CURRENCY_USD, Duration::from_secs(10))
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "admin live fx refresh failed");
            S::BAD_GATEWAY
        })?;
    let mut conn = c.pool.acquire().await.map_err(db)?;
    audit(
        &mut conn,
        a.id,
        "fx.refresh",
        json!({
            "currency": row.currency,
            "cny_micro_per_unit": row.cny_micro_per_unit,
            "fx_date": row.fx_date,
            "source": row.source
        }),
    )
    .await
    .map_err(db)?;
    Ok(Json(rate_obj(
        "daily",
        false,
        Some(row.cny_micro_per_unit),
        Some(row.fx_date),
        Some(&row.source),
        Some(row.fetched_at),
    )))
}

/// `POST /api/admin/fx/sync-models` — recalculates `billing_rates` for every
/// `currency='USD'` registry model from the live rate, bumps `billing_version`,
/// and records an audit entry. `CNY` models are untouched.
pub(super) async fn sync_models(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
) -> Result<Json<Value>> {
    let today = live_fx::shanghai_today();
    let row = match live_fx::daily_exact(&c.pool, today, live_fx::CURRENCY_USD)
        .await
        .map_err(db)?
    {
        Some(row) => row,
        None => {
            match live_fx::refresh_and_store(
                &c.pool,
                live_fx::CURRENCY_USD,
                Duration::from_secs(10),
            )
            .await
            {
                Ok(row) => row,
                Err(err) => {
                    tracing::warn!(error = %err, "sync-models live refresh failed");
                    live_fx::latest_within(
                        &c.pool,
                        today,
                        live_fx::CURRENCY_USD,
                        live_fx::MAX_LOOKBACK_DAYS,
                    )
                    .await
                    .map_err(db)?
                    .ok_or(S::SERVICE_UNAVAILABLE)?
                }
            }
        }
    };
    let fx = row.cny_micro_per_unit;
    let mut tx = c.pool.begin().await.map_err(db)?;
    let models = sqlx::query(
        "SELECT id,cost_rates::bigint[] AS rates FROM llm_model_registry
 WHERE currency=$1 FOR UPDATE",
    )
    .bind(live_fx::CURRENCY_USD)
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let mut updated = 0i64;
    for model in &models {
        let id: Uuid = model.try_get("id").map_err(db)?;
        let rates: Vec<i64> = model.try_get("rates").map_err(db)?;
        let billing = live_fx::convert_rates(&rates, fx).map_err(|_| S::UNPROCESSABLE_ENTITY)?;
        sqlx::query(
            "UPDATE llm_model_registry
 SET billing_rates=$2::bigint[], billing_version=billing_version+1 WHERE id=$1",
        )
        .bind(id)
        .bind(billing)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        updated += 1;
    }
    audit(
        &mut tx,
        a.id,
        "fx.sync_models",
        json!({
            "currency": live_fx::CURRENCY_USD,
            "cny_micro_per_unit": fx,
            "fx_date": row.fx_date,
            "updated": updated
        }),
    )
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(json!({
        "currency": live_fx::CURRENCY_USD,
        "cny_micro_per_unit": fx,
        "rate": live_fx::rate_number(fx),
        "updated": updated,
        "fx_date": row.fx_date,
        "source": row.source,
        "fetched_at": row.fetched_at
    })))
}
