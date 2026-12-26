//! The exact bytes of `GET /audit/ocsf`: the fields, their order and the
//! JSON escapes. A collector can keep a hash of each event.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::service::{ActChain, NarrowSpec, ocsf_event, ocsf_event_in_chain};
use san_mateo::store::{ApprovalMode, GrantCallRow, GrantIntegration};
use san_mateo::{GrantSpec, Store as _};
use serde_json::Value;
use tower::ServiceExt as _;
use uuid::Uuid;

/// The content type and the body of a `GET` that must succeed.
async fn get(h: &Harness, uri: &str) -> (String, String) {
    let req = Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let content_type = res.headers()["content-type"].to_str().unwrap().to_owned();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (content_type, String::from_utf8(body.to_vec()).unwrap())
}

/// A call with each optional field, and texts that JSON must escape.
fn full_call(grant_id: Uuid) -> GrantCallRow {
    GrantCallRow {
        id: Uuid::from_u128(1),
        environment: "dev".to_owned(),
        grant_id,
        integration: "crm".to_owned(),
        connection_id: Some("conn \"1\"".to_owned()),
        method: "PATCH".to_owned(),
        path: "/v3/notes/é\\1".to_owned(),
        status: Some(503),
        verdict: 0,
        at: start() + chrono::Duration::milliseconds(1_234),
        goal: Some("plan\n\u{1}".to_owned()),
        intent: Some("</script>\u{7f}".to_owned()),
    }
}

/// A refused call with no optional field.
fn bare_call(grant_id: Uuid) -> GrantCallRow {
    GrantCallRow {
        id: Uuid::from_u128(2),
        connection_id: None,
        method: "TRACE".to_owned(),
        path: "/".to_owned(),
        status: None,
        verdict: 5,
        goal: None,
        intent: None,
        ..full_call(grant_id)
    }
}

/// The JSON of [`full_call`] with the actor and the chain in `actor` and
/// `chain`.
fn full_text(actor: &str, grant: Uuid, chain: &str) -> String {
    let id = Uuid::from_u128(1);
    let time = (start() + chrono::Duration::milliseconds(1_234)).timestamp_millis();
    let version = env!("CARGO_PKG_VERSION");
    [
        r#"{"activity_id":3,"activity_name":"Update","actor":{"#,
        actor,
        &format!(r#""session":{{"uid":"{grant}"}}"#),
        if actor.is_empty() { "" } else { USER },
        r#"},"api":{"operation":"PATCH","request":{"data":{"goal":"plan\n\u0001","#,
        "\"intent\":\"</script>\u{7f}\"},",
        &format!(r#""uid":"{id}"}},"service":{{"name":"crm"}}}},"#),
        r#""category_name":"Application Activity","category_uid":6,"#,
        r#""class_name":"API Activity","class_uid":6003,"#,
        r#""cloud":{"provider":"self-hosted"},"#,
        r#""http_request":{"http_method":"PATCH","url":{"path":"/v3/notes/é\\1"}},"#,
        r#""http_response":{"code":503},"#,
        r#""metadata":{"log_name":"grant_calls","product":{"name":"San Mateo","#,
        &format!(r#""vendor_name":"San Mateo","version":"{version}"}},"#),
        &format!(r#""uid":"{id}","version":"1.3.0"}},"osint":[],"#),
        r#""resources":[{"name":"crm","type":"connection","uid":"conn \"1\""}],"#,
        r#""severity":"Low","severity_id":2,"src_endpoint":{},"#,
        r#""status":"Failure","status_code":"503","status_detail":"allow","status_id":2,"#,
        &format!(r#""time":{time},"type_name":"API Activity: Update","type_uid":600303,"#),
        r#""unmapped":{"san_mateo":{"#,
        &format!(r#""act":{{"sub":"urn:san-mateo:grant:{grant}"}},"actchain":{chain},"#),
        r#""environment":"dev","verdict":0}}}"#,
    ]
    .concat()
}

/// The user of a grant whose end user is `user-1`.
const USER: &str = r#","user":{"type":"User","type_id":1,"uid":"user-1"}"#;

/// The JSON of [`bare_call`] of a grant that is gone.
fn bare_text(grant: Uuid) -> String {
    let id = Uuid::from_u128(2);
    let time = (start() + chrono::Duration::milliseconds(1_234)).timestamp_millis();
    let version = env!("CARGO_PKG_VERSION");
    [
        r#"{"activity_id":99,"activity_name":"Other","#,
        &format!(r#""actor":{{"session":{{"uid":"{grant}"}}}},"#),
        &format!(r#""api":{{"operation":"TRACE","request":{{"uid":"{id}"}},"#),
        r#""service":{"name":"crm"}},"#,
        r#""category_name":"Application Activity","category_uid":6,"#,
        r#""class_name":"API Activity","class_uid":6003,"#,
        r#""cloud":{"provider":"self-hosted"},"#,
        r#""http_request":{"http_method":"TRACE","url":{"path":"/"}},"#,
        r#""metadata":{"log_name":"grant_calls","product":{"name":"San Mateo","#,
        &format!(r#""vendor_name":"San Mateo","version":"{version}"}},"#),
        &format!(r#""uid":"{id}","version":"1.3.0"}},"osint":[],"#),
        r#""severity":"Medium","severity_id":3,"src_endpoint":{},"#,
        r#""status":"Failure","status_detail":"read_only","status_id":2,"#,
        &format!(r#""time":{time},"type_name":"API Activity: Other","type_uid":600399,"#),
        r#""unmapped":{"san_mateo":{"#,
        &format!(r#""act":{{"sub":"urn:san-mateo:grant:{grant}"}},"actchain":[],"#),
        r#""actchain_truncated":true,"environment":"dev","verdict":5}}}"#,
    ]
    .concat()
}

#[tokio::test]
async fn the_export_has_exact_bytes() {
    let h = ready().await;
    let empty = get(&h, "/audit/ocsf").await;
    assert_eq!(empty.0, "application/json");
    assert_eq!(empty.1, r#"{"data":[],"next_cursor":null}"#);

    let spec = GrantSpec {
        display_name: "agent \"a\"".to_owned(),
        end_user_id: "user-1".to_owned(),
        integrations: vec![GrantIntegration::new("crm".to_owned(), true)],
        expires_in_ms: 3_600_000,
        max_uses: None,
        require_purpose: false,
        approval: ApprovalMode::None,
        require_dpop: false,
        dpop_jkt: None,
    };
    let root = h.san.create_grant("dev", spec).await.unwrap();
    let narrow = NarrowSpec {
        display_name: "child\t1".to_owned(),
        ..NarrowSpec::default()
    };
    let child = h
        .san
        .narrow_grant(root.token.expose(), narrow)
        .await
        .unwrap();
    let gone = Uuid::from_u128(77);
    for row in [full_call(child.grant.id), bare_call(gone)] {
        h.store.insert_grant_call(row).await.unwrap();
    }
    let first = full_text(
        r#""app_name":"child\t1","#,
        child.grant.id,
        &format!(r#"[{{"sub":"urn:san-mateo:grant:{}"}}]"#, root.grant.id),
    );
    let (content_type, body) = get(&h, "/audit/ocsf").await;
    assert_eq!(content_type, "application/json");
    let second = bare_text(gone);
    assert_eq!(
        body,
        format!(r#"{{"data":[{first},{second}],"next_cursor":null}}"#)
    );

    // The library page holds the same events, and a page that is not the
    // last one has the cursor text.
    let page = h.san.audit_ocsf("dev", None, 1).await.unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].to_string(), first);
    let cursor = page.next_cursor.unwrap();
    let (_, body) = get(&h, "/audit/ocsf?limit=1").await;
    assert_eq!(
        body,
        format!(r#"{{"data":[{first}],"next_cursor":"{cursor}"}}"#)
    );
}

#[test]
fn the_event_functions_have_exact_bytes() {
    let grant = Uuid::from_u128(77);
    let full = ocsf_event(&full_call(grant), None);
    assert_eq!(full.to_string(), full_text("", grant, "[]"));
    let chain = ActChain {
        above: Vec::new(),
        truncated: true,
    };
    let bare = ocsf_event_in_chain(&bare_call(grant), None, &chain);
    let text = bare_text(grant);
    assert_eq!(bare.to_string(), text);
    // The numbers of the value compare equal to those of a parsed reply.
    assert_eq!(bare, serde_json::from_str::<Value>(&text).unwrap());
}
