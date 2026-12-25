use chrono::NaiveDate;
use hub::llm::vault::MasterKey;
use hub::store::{gateway::Admission, llm::*, PgStore};
use uuid::Uuid;

#[tokio::test]
async fn postgres_route_and_budget_contract() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let db = PgStore::connect(&url, 4).await?;
    db.migrate().await?;
    let pool = db.pool();
    let team = Uuid::new_v4();
    let user = Uuid::new_v4();
    let endpoint = Uuid::new_v4();
    let cred = Uuid::new_v4();
    let shared = Uuid::new_v4();
    let dedicated = Uuid::new_v4();
    let model = Uuid::new_v4();
    let base = "https://zenmux.ai/api/anthropic";
    let key = MasterKey::from_bytes([91; 32], None);
    let sealed = key.seal_route(cred, endpoint, base, "test-secret")?;
    let slug = format!("t{}", &team.simple().to_string()[..16]);
    sqlx::raw_sql(&format!("INSERT INTO teams(id,slug,name) VALUES('{team}','{slug}','test');
 INSERT INTO users(id,created_at) VALUES('{user}',now());
 INSERT INTO team_memberships(team_id,user_id,role) VALUES('{team}','{user}','member');
 INSERT INTO llm_endpoints(id,vendor,base_url,region,compliance,enabled) VALUES('{endpoint}','zenmux','{base}','global','approved',true);
 INSERT INTO llm_model_registry VALUES('{model}','public','vendor/remote','Model',true,'overseas_premium',1000,8192,7,8,'USD',ARRAY[1000000,0,0,1000000]::bigint[],ARRAY[2000000,0,0,2000000]::bigint[],true);
 INSERT INTO llm_pricing_fx VALUES('2041-01-01','USD',7000000) ON CONFLICT DO NOTHING;")).execute(pool).await?;
    sqlx::query("INSERT INTO llm_credentials(id,endpoint_id,key_version,key_nonce,encrypted_api_key,enabled) VALUES($1,$2,$3,$4,$5,true)")
 .bind(cred).bind(endpoint).bind(sealed.key_version).bind(sealed.nonce.as_slice()).bind(sealed.ciphertext).execute(pool).await?;
    for route in [shared, dedicated] {
        sqlx::raw_sql(&format!("INSERT INTO llm_routes VALUES('{route}','{endpoint}','{cred}','overseas_premium',true);
 INSERT INTO llm_model_bindings(team_id,route_id,model,group_key,enabled) VALUES('{team}','{route}','{model}','overseas_premium',true);")).execute(pool).await?;
    }
    assert!(db.llm_user_catalog(user).await?.is_empty());
    assert!(db.llm_route(team, "public").await?.is_none());
    for (route, exclusive) in [(shared, false), (dedicated, true)] {
        sqlx::query("INSERT INTO llm_team_route_grants VALUES($1,$2,$3,true)")
            .bind(team)
            .bind(route)
            .bind(exclusive)
            .execute(pool)
            .await?;
        assert_eq!(
            db.llm_route(team, "public")
                .await?
                .unwrap()
                .model
                .upstream_id,
            route
        );
    }
    let route = db.llm_route(team, "public").await?.unwrap();
    assert_eq!(route.target, "vendor/remote");
    assert!(db.llm_user_catalog(user).await?[0].models[0].supports_thinking);
    let u = &route.upstream;
    assert_eq!(
        key.decrypt(
            u.team_id,
            &u.vendor,
            u.key_version,
            &u.key_nonce,
            &u.encrypted_api_key
        )?
        .as_str(),
        "test-secret"
    );
    assert!(key
        .decrypt(
            team,
            &u.vendor,
            u.key_version,
            &u.key_nonce,
            &u.encrypted_api_key
        )
        .is_err());
    let day = NaiveDate::from_ymd_opt(2041, 1, 31).unwrap();
    let req = Admission {
        route: &route,
        user,
        day,
        policy: Default::default(),
        requested: 1024,
        body_bytes: 300,
    };
    for (scope, subject) in [
        ("org", ""),
        ("member", &user.to_string()),
        ("group", "overseas_premium"),
        ("model", "public"),
    ] {
        sqlx::query("INSERT INTO llm_budget_rules VALUES($1,$2,$3,'month',2500)")
            .bind(team)
            .bind(scope)
            .bind(subject)
            .execute(pool)
            .await?;
        assert!(matches!(db.llm_reserve(&req).await?,Err(s) if s==scope));
        sqlx::query("DELETE FROM llm_budget_rules WHERE team_id=$1")
            .bind(team)
            .execute(pool)
            .await?;
    }
    sqlx::query("INSERT INTO llm_budget_rules VALUES($1,'group','overseas_premium','day',2600)")
        .bind(team)
        .execute(pool)
        .await?;
    let (a, b) = tokio::join!(db.llm_reserve(&req), db.llm_reserve(&req));
    let h = match (a?, b?) {
        (Ok(h), Err("group")) | (Err("group"), Ok(h)) => h,
        _ => panic!("non-atomic hold"),
    };
    assert_eq!(h.tokens, 300);
    sqlx::query("UPDATE llm_intents SET created_at=now()-interval '1 hour' WHERE id=$1")
        .bind(h.id)
        .execute(pool)
        .await?;
    db.migrate().await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM llm_intents WHERE id=$1")
            .bind(h.id)
            .fetch_one(pool)
            .await?,
        "pending_reconcile"
    );
    assert!(matches!(db.llm_reserve(&req).await?, Err("group")));
    let record = LlmUsageRecord {
        intent_id: Some(h.id),
        team_id: team,
        user_id: user,
        device_id: Uuid::new_v4(),
        model_id: "public".into(),
        usage_day: day,
        settlement: SettlementKind::Exact,
        status_code: 200,
        totals: LlmUsageTotals {
            input_tokens: 10,
            cost_micro_cny: 20,
            ..Default::default()
        },
        latency_ms: 3,
        stream: false,
    };
    db.llm_record_usage(&record).await?;
    assert!(db.llm_record_usage(&record).await.is_err());
    let totals:(NaiveDate,i64,i64,i64)=sqlx::query_as("SELECT usage_day,cost_original_micro,procurement_micro_cny,cost_micro_cny FROM llm_usage_events WHERE intent_id=$1").bind(h.id).fetch_one(pool).await?;
    assert_eq!(totals, (day, 10, 70, 20));
    assert_eq!(
        db.llm_usage_totals(team, None, day, day)
            .await?
            .cost_micro_cny,
        20
    );
    sqlx::query("UPDATE llm_routes SET enabled=false WHERE id=$1")
        .bind(dedicated)
        .execute(pool)
        .await?;
    assert!(db.llm_route(team, "public").await?.is_none());
    Ok(())
}
