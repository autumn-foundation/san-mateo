//! The exact bytes of the grant reads: `GET /grants`, `GET /grants/{id}`,
//! `GET /grants/{id}/tree`, `GET /grants/access` and
//! `GET /grants/{id}/calls`. The fields, their order and the JSON escapes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::{
    ApprovalMode, GrantActor, GrantCallRow, GrantIntegration, GrantRow, RateWindow, Store as _,
};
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

fn list(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|x| (*x).to_owned()).collect()
}

fn time(ms: i64) -> chrono::DateTime<chrono::Utc> {
    start() + chrono::Duration::milliseconds(ms)
}

/// The JSON text of a time.
fn text(ms: i64) -> String {
    time(ms).to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

/// The time when each test grant expires.
const END: i64 = 3_600_000;

/// A live grant with no optional field.
fn bare(id: u128) -> GrantRow {
    GrantRow {
        id: Uuid::from_u128(id),
        environment: "dev".to_owned(),
        parent_id: None,
        display_name: "root".to_owned(),
        end_user_id: "user-1".to_owned(),
        token_hash: format!("hash-{id}"),
        integrations: vec![GrantIntegration::new("keyed", false)],
        expires_at: time(END),
        require_purpose: false,
        approval: ApprovalMode::None,
        max_uses: None,
        uses: 0,
        created_at: time(0),
        revoked_at: None,
        last_used_at: None,
        require_dpop: false,
        dpop_jkt: None,
        actor: None,
    }
}

/// A child of `parent` with each optional field but the revocation, and
/// texts that JSON must escape.
fn full(id: u128, parent: u128) -> GrantRow {
    GrantRow {
        parent_id: Some(Uuid::from_u128(parent)),
        display_name: "agent \"é\"\n\u{1}".to_owned(),
        integrations: vec![
            GrantIntegration {
                key: "crm".to_owned(),
                write: true,
                methods: Some(list(&["GET", "POST"])),
                paths: Some(list(&["/v3/\"a\"/**"])),
                tools: Some(list(&["send", "find"])),
                rate: Some(RateWindow {
                    calls: 5,
                    window_ms: 60_000,
                }),
            },
            GrantIntegration::new("k\\2", false),
        ],
        require_purpose: true,
        approval: ApprovalMode::Writes,
        max_uses: Some(10),
        uses: 3,
        created_at: time(1_500),
        last_used_at: Some(time(2_000)),
        require_dpop: true,
        dpop_jkt: Some("thumb".to_owned()),
        actor: Some(GrantActor {
            issuer: "https://idp.example.com".to_owned(),
            subject: "spiffe://example.org/\"a\"".to_owned(),
        }),
        ..bare(id)
    }
}

/// The JSON of [`bare`]. `at` holds the fields that a route adds:
/// `calls_left`, `children`, `depth`, the two `effective_*` fields,
/// `oversubscribed`, `promised` and `standing`. Each is empty, or the text
/// of the field with its comma.
fn bare_text(id: u128, at: [&str; 7]) -> String {
    let id = Uuid::from_u128(id);
    let [
        calls_left,
        children,
        depth,
        effective,
        oversubscribed,
        promised,
        standing,
    ] = at;
    [
        r#"{"actor":null,"approval":"none","authorization_details":["#,
        r#"{"identifier":"keyed","privileges":["read"],"type":"san_mateo_integration"}],"#,
        calls_left,
        children,
        &format!(r#""created_at":"{}","#, text(0)),
        r#""decoy":false,"#,
        depth,
        r#""display_name":"root","dpop_jkt":null,"#,
        effective,
        &format!(r#""end_user_id":"user-1","expires_at":"{}","#, text(END)),
        &format!(r#""id":"{id}","integrations":[{{"key":"keyed","write":false}}],"#),
        r#""last_used_at":null,"max_uses":null,"#,
        oversubscribed,
        r#""parent_id":null,"#,
        promised,
        r#""require_dpop":false,"require_purpose":false,"revoked_at":null,"#,
        standing,
        r#""uses":0}"#,
    ]
    .concat()
}

/// The JSON of [`full`]. `at` is as in [`bare_text`].
fn full_text(id: u128, parent: u128, revoked: Option<i64>, at: [&str; 7]) -> String {
    let (id, parent) = (Uuid::from_u128(id), Uuid::from_u128(parent));
    let revoked = revoked.map_or_else(|| "null".to_owned(), |ms| format!("\"{}\"", text(ms)));
    let [
        calls_left,
        children,
        depth,
        effective,
        oversubscribed,
        promised,
        standing,
    ] = at;
    [
        r#"{"actor":{"issuer":"https://idp.example.com","subject":"spiffe://example.org/\"a\""},"#,
        r#""approval":"writes","authorization_details":["#,
        r#"{"actions":["GET","POST"],"identifier":"crm","paths":["/v3/\"a\"/**"],"#,
        r#""privileges":["read","write"],"rate":{"calls":5,"window_ms":60000},"#,
        r#""tools":["send","find"],"type":"san_mateo_integration"},"#,
        r#"{"identifier":"k\\2","privileges":["read"],"type":"san_mateo_integration"}],"#,
        calls_left,
        children,
        &format!(r#""created_at":"{}","#, text(1_500)),
        r#""decoy":false,"#,
        depth,
        r#""display_name":"agent \"é\"\n\u0001","dpop_jkt":"thumb","#,
        effective,
        &format!(r#""end_user_id":"user-1","expires_at":"{}","#, text(END)),
        &format!(r#""id":"{id}","integrations":["#),
        r#"{"key":"crm","methods":["GET","POST"],"paths":["/v3/\"a\"/**"],"#,
        r#""rate":{"calls":5,"window_ms":60000},"tools":["send","find"],"write":true},"#,
        r#"{"key":"k\\2","write":false}],"#,
        &format!(r#""last_used_at":"{}","max_uses":10,"#, text(2_000)),
        oversubscribed,
        &format!(r#""parent_id":"{parent}","#),
        promised,
        &format!(r#""require_dpop":true,"require_purpose":true,"revoked_at":{revoked},"#),
        standing,
        r#""uses":3}"#,
    ]
    .concat()
}

const PLAIN: [&str; 7] = [""; 7];

/// A root grant, its child, and a revoked grant below the child.
async fn harness() -> Harness {
    let h = ready().await;
    let revoked = GrantRow {
        revoked_at: Some(time(2_500)),
        created_at: time(1_500),
        ..full(3, 2)
    };
    for row in [bare(1), full(2, 1), revoked] {
        h.store.insert_grant(row).await.unwrap();
    }
    h
}

#[tokio::test]
async fn the_grant_list_and_one_grant_have_exact_bytes() {
    let h = ready().await;
    assert_eq!(get(&h, "/grants").await.1, r#"{"data":[]}"#);

    let h = harness().await;
    let one = bare_text(1, PLAIN);
    let two = full_text(2, 1, None, PLAIN);
    let three = full_text(3, 2, Some(2_500), PLAIN);
    let (content_type, body) = get(&h, "/grants").await;
    assert_eq!(content_type, "application/json");
    assert_eq!(body, format!(r#"{{"data":[{one},{two},{three}]}}"#));

    let (_, body) = get(&h, &format!("/grants/{}", Uuid::from_u128(2))).await;
    assert_eq!(body, format!(r#"{{"data":{two}}}"#));
}

#[tokio::test]
async fn the_grant_tree_has_exact_bytes() {
    let h = harness().await;
    let root = Uuid::from_u128(1);
    let one = bare_text(
        1,
        [
            r#""calls_left":null,"#,
            r#""children":1,"#,
            r#""depth":0,"#,
            r#""effective_calls_left":null,"effective_standing":"live","#,
            r#""oversubscribed":false,"#,
            r#""promised":7,"#,
            r#""standing":"live","#,
        ],
    );
    let two = full_text(
        2,
        1,
        None,
        [
            r#""calls_left":7,"#,
            r#""children":1,"#,
            r#""depth":1,"#,
            r#""effective_calls_left":7,"effective_standing":"live","#,
            r#""oversubscribed":false,"#,
            r#""promised":0,"#,
            r#""standing":"live","#,
        ],
    );
    let three = full_text(
        3,
        2,
        Some(2_500),
        [
            r#""calls_left":7,"#,
            r#""children":0,"#,
            r#""depth":2,"#,
            r#""effective_calls_left":7,"effective_standing":"revoked","#,
            r#""oversubscribed":false,"#,
            r#""promised":0,"#,
            r#""standing":"revoked","#,
        ],
    );
    let (content_type, body) = get(&h, &format!("/grants/{root}/tree")).await;
    assert_eq!(content_type, "application/json");
    assert_eq!(
        body,
        format!(
            r#"{{"data":{{"grants":3,"live":2,"nodes":[{one},{two},{three}],"oversubscribed":0,"root_id":"{root}"}}}}"#
        )
    );
}

#[tokio::test]
async fn the_agent_access_has_exact_bytes() {
    let h = harness().await;
    let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let one = bare_text(1, [r#""calls_left":null,"#, "", "", "", "", "", ""]);
    let two = full_text(2, 1, None, [r#""calls_left":7,"#, "", "", "", "", "", ""]);
    let (content_type, body) = get(&h, "/grants/access?end_user_id=user-1").await;
    assert_eq!(content_type, "application/json");
    let integrations = [
        format!(r#"{{"access":"write","grant_ids":["{b}"],"integration":"crm"}},"#),
        format!(r#"{{"access":"read","grant_ids":["{b}"],"integration":"k\\2"}},"#),
        format!(r#"{{"access":"read","grant_ids":["{a}"],"integration":"keyed"}}"#),
    ]
    .concat();
    assert_eq!(
        body,
        format!(
            r#"{{"data":{{"end_user_id":"user-1","grants":[{one},{two}],"integrations":[{integrations}]}}}}"#
        )
    );
}

#[tokio::test]
async fn the_call_log_has_exact_bytes() {
    let h = harness().await;
    let uri = format!("/grants/{}/calls", Uuid::from_u128(2));
    assert_eq!(get(&h, &uri).await.1, r#"{"data":[]}"#);
    let call = GrantCallRow {
        id: Uuid::from_u128(11),
        environment: "dev".to_owned(),
        grant_id: Uuid::from_u128(2),
        integration: "crm".to_owned(),
        connection_id: Some("conn \"1\"".to_owned()),
        method: "PATCH".to_owned(),
        path: "/v3/notes/é\\1".to_owned(),
        status: Some(503),
        verdict: 0,
        at: time(1_234),
        goal: Some("plan\n\u{1}".to_owned()),
        intent: Some("</script>\u{7f}".to_owned()),
    };
    let refused = GrantCallRow {
        id: Uuid::from_u128(12),
        connection_id: None,
        status: None,
        verdict: 5,
        at: time(1_000),
        goal: None,
        intent: None,
        ..call.clone()
    };
    for row in [refused, call] {
        h.store.insert_grant_call(row).await.unwrap();
    }
    let first = [
        &format!(r#"{{"at":"{}","connection_id":"conn \"1\"","#, text(1_234)),
        r#""goal":"plan\n\u0001","#,
        &format!(r#""id":"{}","integration":"crm","#, Uuid::from_u128(11)),
        "\"intent\":\"</script>\u{7f}\",",
        r#""method":"PATCH","path":"/v3/notes/é\\1","status":503,"verdict":"allow"}"#,
    ]
    .concat();
    let second = [
        &format!(
            r#"{{"at":"{}","connection_id":null,"goal":null,"#,
            text(1_000)
        ),
        &format!(r#""id":"{}","integration":"crm","#, Uuid::from_u128(12)),
        r#""intent":null,"method":"PATCH","path":"/v3/notes/é\\1","#,
        r#""status":null,"verdict":"read_only"}"#,
    ]
    .concat();
    let (content_type, body) = get(&h, &uri).await;
    assert_eq!(content_type, "application/json");
    assert_eq!(body, format!(r#"{{"data":[{first},{second}]}}"#));
}
