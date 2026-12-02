//! The Aliyun PNVS client against a loopback mock server that re-verifies the
//! ACS3-HMAC-SHA256 signature and checks the parameters. No real Aliyun calls.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use hub::identity::Identifier;
use hub::sms::acs3;
use hub::sms::{AliyunPnvs, AliyunPnvsConfig, SmsCheck, SmsError, SmsVerifier};
use serde_json::json;

const AK: &str = "LTAI-test-id";
const SK: &str = "test-secret";

#[derive(Clone, Default)]
struct Mock {
    calls: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    mode: Arc<Mutex<&'static str>>,
}

async fn handler(
    State(m): State<Mock>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> impl IntoResponse {
    // Recompute the signature from what actually arrived on the wire.
    let auth = headers["authorization"].to_str().unwrap().to_string();
    let signed: Vec<&str> = auth
        .split("SignedHeaders=")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .split(';')
        .collect();
    let mut h = BTreeMap::new();
    for name in &signed {
        h.insert(
            name.to_string(),
            headers[*name].to_str().unwrap().to_string(),
        );
    }
    let expected = acs3::authorization(
        "POST",
        "/",
        &q,
        &h,
        headers["x-acs-content-sha256"].to_str().unwrap(),
        AK,
        SK,
    );
    if auth != expected {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "Code": "SignatureDoesNotMatch" })),
        );
    }
    for required in [
        "host",
        "x-acs-action",
        "x-acs-version",
        "x-acs-date",
        "x-acs-signature-nonce",
        "x-acs-content-sha256",
    ] {
        assert!(signed.contains(&required), "{required} not signed");
    }
    assert_eq!(headers["x-acs-version"], "2017-05-25");
    let action = headers["x-acs-action"].to_str().unwrap().to_string();
    let mut rec = q.clone();
    rec.insert("_action".into(), action.clone());
    m.calls.lock().unwrap().push(rec);

    let mode = *m.mode.lock().unwrap();
    if mode == "throttle" {
        return (
            StatusCode::OK,
            Json(
                json!({ "Code": "biz.FREQUENCY", "Message": "check frequency", "Success": false }),
            ),
        );
    }
    if mode == "arrears" {
        return (
            StatusCode::OK,
            Json(json!({ "Code": "isv.OUT_OF_SERVICE", "Message": "业务停机", "Success": false })),
        );
    }
    if mode == "validate_fail" {
        return (
            StatusCode::OK,
            Json(json!({ "Code": "isv.ValidateFail", "Message": "验证失败", "Success": false })),
        );
    }
    if mode == "auth" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "Code": "InvalidAccessKeyId.NotFound" })),
        );
    }
    match action.as_str() {
        "SendSmsVerifyCode" => (
            StatusCode::OK,
            Json(json!({ "Code": "OK", "Success": true, "Message": "成功",
                         "Model": { "BizId": "b1", "RequestId": "r1" } })),
        ),
        "CheckSmsVerifyCode" => {
            let pass = q.get("VerifyCode").map(String::as_str) == Some("424242");
            (
                StatusCode::OK,
                Json(json!({ "Code": "OK", "Success": true,
                             "Model": { "VerifyResult": if pass { "PASS" } else { "UNKNOWN" } } })),
            )
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "Code": "InvalidAction" })),
        ),
    }
}

async fn start() -> (Mock, AliyunPnvs) {
    let mock = Mock::default();
    *mock.mode.lock().unwrap() = "ok";
    let app = Router::new()
        .route("/", post(handler))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let pnvs = AliyunPnvs::with_client(
        AliyunPnvsConfig {
            endpoint: format!("http://{addr}"),
            access_key_id: AK.into(),
            access_key_secret: SK.into(),
            sign_name: "测试签名".into(),
            template_code: "100001".into(),
            template_param: r###"{"code":"##code##","min":"5"}"###.into(),
            scheme_name: None,
            code_length: 6,
            valid_time_seconds: 300,
            interval_seconds: 60,
        },
        client,
    )
    .unwrap();
    (mock, pnvs)
}

#[tokio::test]
async fn send_and_check_are_signed_and_parameterized() {
    let (mock, pnvs) = start().await;
    let phone = Identifier::phone("+8613812345678").unwrap();
    pnvs.send_code(&phone).await.unwrap();
    assert_eq!(
        pnvs.check_code(&phone, "424242").await.unwrap(),
        SmsCheck::Pass
    );
    assert_eq!(
        pnvs.check_code(&phone, "000000").await.unwrap(),
        SmsCheck::Fail
    );

    let calls = mock.calls.lock().unwrap().clone();
    let send = &calls[0];
    assert_eq!(send["_action"], "SendSmsVerifyCode");
    assert_eq!(send["PhoneNumber"], "13812345678");
    assert_eq!(send["CountryCode"], "86");
    assert_eq!(send["SignName"], "测试签名");
    assert_eq!(send["TemplateCode"], "100001");
    assert_eq!(
        send["TemplateParam"],
        r###"{"code":"##code##","min":"5"}"###
    );
    assert_eq!(send["CodeLength"], "6");
    assert_eq!(send["CodeType"], "1");
    assert_eq!(send["ValidTime"], "300");
    assert_eq!(send["ReturnVerifyCode"], "false");
    assert!(!send.contains_key("VerifyCode"));
    let check = &calls[1];
    assert_eq!(check["_action"], "CheckSmsVerifyCode");
    assert_eq!(check["VerifyCode"], "424242");
    assert_eq!(check["PhoneNumber"], "13812345678");
}

#[tokio::test]
async fn provider_errors_are_classified() {
    let (mock, pnvs) = start().await;
    let phone = Identifier::phone("13812345678").unwrap();
    *mock.mode.lock().unwrap() = "throttle";
    assert_eq!(
        pnvs.send_code(&phone).await,
        Err(SmsError::Rejected {
            code: "biz.FREQUENCY".into(),
            http_status: 200
        })
    );
    // Throttling and arrears are outages, never a user's wrong code: counting them
    // as failures would lock every member out during an account problem.
    assert_eq!(
        pnvs.check_code(&phone, "424242").await,
        Err(SmsError::Rejected {
            code: "biz.FREQUENCY".into(),
            http_status: 200
        })
    );
    *mock.mode.lock().unwrap() = "arrears";
    assert_eq!(
        pnvs.check_code(&phone, "424242").await,
        Err(SmsError::Rejected {
            code: "isv.OUT_OF_SERVICE".into(),
            http_status: 200
        })
    );
    // The documented wrong/expired/superseded-code rejection is a failed check.
    *mock.mode.lock().unwrap() = "validate_fail";
    assert_eq!(pnvs.check_code(&phone, "424242").await, Ok(SmsCheck::Fail));
    *mock.mode.lock().unwrap() = "auth";
    assert!(matches!(
        pnvs.check_code(&phone, "424242").await,
        Err(SmsError::Rejected {
            http_status: 403,
            ..
        })
    ));
}
