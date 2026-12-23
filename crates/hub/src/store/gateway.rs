//! Single-instance admission. The critical section ends only after the intent is durable.
//! Open and pending_reconcile intents count against limits until atomically settled.
use super::llm::*;
use crate::llm::{
    service::month_start,
    usage::{cost_micro, TokenUsage},
};
use chrono::NaiveDate;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct Route {
    pub model: LlmModelRow,
    pub upstream: LlmUpstreamRow,
    pub target: String,
    pub group: String,
    pub cost: LlmPrices,
    pub currency: String,
    pub cost_version: i64,
    pub billing_version: i64,
}
pub struct Admission<'a> {
    pub route: &'a Route,
    pub user: Uuid,
    pub day: NaiveDate,
    pub policy: LlmPolicy,
    pub requested: i32,
    /// Decompressed wire bytes, before the public model alias is replaced.
    pub body_bytes: usize,
}
pub struct Hold {
    pub id: Uuid,
    pub tokens: i32,
    pub amount: i64,
}

impl Admission<'_> {
    pub fn limits(&self) -> Vec<(&'static str, NaiveDate, i64)> {
        let p = self.policy;
        let mut v = vec![
            ("member", self.day, p.member_daily_cap_micro),
            ("org", self.day, p.team_daily_cap_micro),
        ];
        for (s, c) in [
            ("member", p.member_monthly_cap_micro),
            ("org", p.team_monthly_cap_micro),
        ] {
            if let Some(cap) = c {
                v.push((s, month_start(self.day), cap));
            }
        }
        v
    }
    // Fixed-rate Messages routes must bound tokenized text by UTF-8 bytes plus
    // framing. Context capacity is the ceiling, not the size of every prompt.
    pub fn fit(&self, remaining: i64, scope: &'static str) -> Result<Hold, &'static str> {
        let m = &self.route.model;
        let p = m.prices;
        let input = p
            .input_per_1m_micro
            .max(p.cache_read_per_1m_micro)
            .max(p.cache_write_per_1m_micro);
        const FRAMING_TOKENS: usize = 1024;
        let input_tokens = self
            .body_bytes
            .saturating_add(FRAMING_TOKENS)
            .saturating_add(self.route.target.len().saturating_sub(m.model_id.len()))
            .min(m.context_window as usize) as i64;
        let bound = |n: i32| {
            cost_micro(
                &TokenUsage {
                    input_tokens,
                    output_tokens: n.into(),
                    ..Default::default()
                },
                &LlmPrices {
                    input_per_1m_micro: input,
                    ..p
                },
            )
        };
        let mut hi = self.requested;
        let mut lo = hi.min(256);
        if bound(lo) > remaining {
            return Err(scope);
        }
        while lo < hi {
            let mid = lo + (hi - lo + 1) / 2;
            if bound(mid) <= remaining {
                lo = mid
            } else {
                hi = mid - 1
            }
        }
        Ok(Hold {
            id: Uuid::new_v4(),
            tokens: lo,
            amount: bound(lo),
        })
    }
}
fn rates(p: LlmPrices) -> [i64; 4] {
    [
        p.input_per_1m_micro,
        p.cache_read_per_1m_micro,
        p.cache_write_per_1m_micro,
        p.output_per_1m_micro,
    ]
}
pub fn prices(a: Vec<i64>) -> anyhow::Result<LlmPrices> {
    let [input_per_1m_micro, cache_read_per_1m_micro, cache_write_per_1m_micro, output_per_1m_micro] =
        a[..]
    else {
        anyhow::bail!("invalid rate card")
    };
    Ok(LlmPrices {
        input_per_1m_micro,
        cache_read_per_1m_micro,
        cache_write_per_1m_micro,
        output_per_1m_micro,
    })
}

pub async fn reserve(
    pool: &PgPool,
    r: &Admission<'_>,
) -> anyhow::Result<Result<Hold, &'static str>> {
    static LOCKS: [tokio::sync::Mutex<()>; 64] = [const { tokio::sync::Mutex::const_new(()) }; 64];
    let route = r.route;
    let m = &route.model;
    let team = m.team_id;
    let guard = LOCKS[team.as_bytes()[0] as usize % 64].lock().await;
    let month = month_start(r.day);
    let fx: i64 = if route.currency == "CNY" {
        1000000
    } else {
        sqlx::query_scalar(
            "SELECT cny_micro_per_unit FROM llm_pricing_fx WHERE month_start=$1 AND currency=$2",
        )
        .bind(month)
        .bind(&route.currency)
        .fetch_one(pool)
        .await?
    };
    let mut limits = r.limits();
    let rules = sqlx::query(
        "SELECT scope,period,cap_micro FROM llm_budget_rules WHERE team_id=$1
 AND subject=CASE scope WHEN 'org' THEN '' WHEN 'member' THEN $2 WHEN 'model' THEN $3 ELSE $4 END",
    )
    .bind(team)
    .bind(r.user.to_string())
    .bind(&m.model_id)
    .bind(&route.group)
    .fetch_all(pool)
    .await?;
    for row in rules {
        let scope = match row.try_get::<&str, _>("scope")? {
            "org" => "org",
            "member" => "member",
            "group" => "group",
            "model" => "model",
            _ => anyhow::bail!("unknown scope"),
        };
        let from = if row.try_get::<&str, _>("period")? == "day" {
            r.day
        } else {
            month
        };
        limits.push((scope, from, row.try_get("cap_micro")?));
    }
    // One snapshot across both sides of the handoff from reservation to daily totals.
    let rows=sqlx::query("WITH spend AS (
 SELECT user_id,model_id,usage_day,cost_micro_cny AS amount FROM llm_usage_daily
 WHERE team_id=$1 AND usage_day BETWEEN $2 AND $3
 UNION ALL SELECT user_id,model_id,usage_day,reserved_micro FROM llm_intents
 WHERE team_id=$1 AND usage_day BETWEEN $2 AND $3 AND status<>'settled')
 SELECT usage_day, sum(amount)::bigint AS org,coalesce(sum(amount) FILTER(WHERE user_id=$4),0)::bigint AS member,
 coalesce(sum(amount) FILTER(WHERE model_id=$5),0)::bigint AS model FROM spend GROUP BY usage_day")
.bind(team)
.bind(month)
.bind(r.day)
.bind(r.user)
.bind(&m.model_id)
.fetch_all(pool).await?;
    let groups=sqlx::query("SELECT usage_day,sum(coalesce(billing_micro,reserved_micro))::bigint AS spent FROM llm_intents WHERE team_id=$1 AND usage_day BETWEEN $2 AND $3 AND group_key=$4 GROUP BY usage_day")
.bind(team)
.bind(month)
.bind(r.day)
.bind(&route.group)
.fetch_all(pool).await?;
    let mut tight = (i64::MAX, "org");
    for (scope, from, cap) in limits {
        let mut left = cap;
        let (data, col) = if scope == "group" {
            (&groups, "spent")
        } else {
            (&rows, scope)
        };
        for row in data {
            if row.try_get::<NaiveDate, _>("usage_day")? >= from {
                left = left.saturating_sub(row.try_get(col)?);
            }
        }
        if left < tight.0 {
            tight = (left, scope)
        }
    }
    let h = match r.fit(tight.0, tight.1) {
        Ok(h) => h,
        Err(s) => return Ok(Err(s)),
    };
    // Keep the stripe through commit even when the HTTP future is dropped.
    let mut tx = pool.begin().await?;
    if sqlx::query("SELECT id FROM teams WHERE id=$1 AND archived_at IS NULL FOR SHARE")
        .bind(team)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
    {
        return Ok(Err("org"));
    }
    let insert=sqlx::query("INSERT INTO llm_intents(id,team_id,user_id,usage_day,model_id,group_key,route_id,cost_version,billing_version,currency,cost_rates,billing_rates,fx,reserved_micro,max_tokens)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::bigint[],$12::bigint[],$13,$14,$15)")
.bind(h.id)
.bind(team)
.bind(r.user)
.bind(r.day)
.bind(m.model_id.clone())
.bind(route.group.clone())
.bind(m.upstream_id)
.bind(route.cost_version)
.bind(route.billing_version)
.bind(route.currency.clone())
.bind(rates(route.cost).to_vec())
.bind(rates(m.prices).to_vec())
.bind(fx)
.bind(h.amount)
.bind(h.tokens);
    tokio::spawn(async move {
        let _guard = guard;
        insert.execute(&mut *tx).await?;
        tx.commit().await
    })
    .await??;
    Ok(Ok(h))
}

pub async fn settle(
    db: &mut sqlx::PgConnection,
    id: Uuid,
    r: &LlmUsageRecord,
) -> anyhow::Result<()> {
    let row=sqlx::query("SELECT cost_rates::bigint[] AS rates,billing_rates::bigint[] AS billing,currency,fx FROM llm_intents WHERE id=$1 AND team_id=$2 AND user_id=$3 AND usage_day=$4 AND model_id=$5 AND status<>'settled' FOR UPDATE")
.bind(id)
.bind(r.team_id)
.bind(r.user_id)
.bind(r.usage_day)
.bind(&r.model_id)
.fetch_one(&mut *db).await?;
    let t = r.totals;
    let tokens = TokenUsage {
        input_tokens: t.input_tokens,
        output_tokens: t.output_tokens,
        cache_read_tokens: t.cache_read_tokens,
        cache_write_tokens: t.cache_write_tokens,
    };
    anyhow::ensure!(
        cost_micro(&tokens, &prices(row.try_get("billing")?)?) == t.cost_micro_cny,
        "billing rate mismatch"
    );
    let original = cost_micro(&tokens, &prices(row.try_get("rates")?)?);
    let fx: i64 = row.try_get("fx")?;
    let cny = i64::try_from((i128::from(original) * i128::from(fx) + 999999) / 1000000)?;
    let currency: String = row.try_get("currency")?;
    sqlx::query("UPDATE llm_intents SET status='settled',cost_original_micro=$2,cost_cny_micro=$3,billing_micro=$4 WHERE id=$1")
.bind(id)
.bind(original)
.bind(cny)
.bind(t.cost_micro_cny)
.execute(&mut *db).await?;
    sqlx::query(
        "INSERT INTO llm_procurement_daily VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT(team_id,user_id,usage_day,model_id,currency) DO UPDATE SET
 original_micro=llm_procurement_daily.original_micro+excluded.original_micro,
 cny_micro=llm_procurement_daily.cny_micro+excluded.cny_micro,
 billing_micro=llm_procurement_daily.billing_micro+excluded.billing_micro",
    )
    .bind(r.team_id)
    .bind(r.user_id)
    .bind(r.usage_day)
    .bind(&r.model_id)
    .bind(currency)
    .bind(original)
    .bind(cny)
    .bind(t.cost_micro_cny)
    .execute(db)
    .await?;
    Ok(())
}
