//! The exact bytes of the list replies of `GET /connections` and
//! `GET /providers`: the fields, their order and the JSON escapes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::Store as _;
use san_mateo::{Credentials, EndUser, ImportConnection, Organization, Registry, Secret};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

/// The content type and the body of a `GET` that must succeed.
async fn get(h: &Harness, uri: &str) -> (String, String) {
    let req = Request::builder()
        .uri(uri)
        .header("authorization", "Bearer sk_test_dev_0123456789")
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

fn connection(id: &str, metadata: &Value, end_user: Option<EndUser>) -> ImportConnection {
    ImportConnection {
        connection_id: Some(id.to_owned()),
        provider_config_key: "keyed".to_owned(),
        credentials: Credentials::ApiKey {
            api_key: Secret::new("zz"),
        },
        connection_config: Map::new(),
        metadata: metadata.as_object().unwrap().clone(),
        tags: [("t\"1".to_owned(), "é\n".to_owned())].into(),
        end_user,
        webhook_url_override: None,
    }
}

/// Reads the internal id of a connection.
async fn internal_id(h: &Harness, id: &str) -> String {
    let row = h.store.get_connection("dev", "keyed", id).await.unwrap();
    row.unwrap().id.to_string()
}

#[tokio::test]
async fn the_connection_list_has_exact_bytes() {
    let h = ready().await;
    assert_eq!(get(&h, "/connections").await.1, r#"{"connections":[]}"#);

    let organization = Some(Organization {
        id: "org-1".to_owned(),
        display_name: None,
    });
    let full = EndUser {
        id: "user \\1".to_owned(),
        email: Some("a@example.com".to_owned()),
        display_name: Some("Ada\t\u{1}".to_owned()),
        tags: [("k".to_owned(), "v".to_owned())].into(),
        organization,
    };
    let small = EndUser {
        id: "user-2".to_owned(),
        ..EndUser::default()
    };
    let metadata = json!({
        "z": [1, 2.5, null, true],
        "a": {"deep": "</script>\u{7f}"},
        "webhookSecret": "shared",
    });
    for (id, metadata, user) in [
        ("c-1", metadata, Some(full)),
        ("c-2", json!({}), Some(small)),
        ("c-3", json!({}), None),
    ] {
        let new = connection(id, &metadata, user);
        h.san.import_connection("dev", new).await.unwrap();
        h.clock.advance(chrono::Duration::milliseconds(1_500));
    }
    let row = h.store.get_connection("dev", "keyed", "c-3").await.unwrap();
    let mut row = row.unwrap();
    row.refresh_exhausted = true;
    h.store.update_connection(&row).await.unwrap().unwrap();

    let created = |ms| {
        (start() + chrono::Duration::milliseconds(ms))
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    };
    let (content_type, body) = get(&h, "/connections").await;
    assert_eq!(content_type, "application/json");
    let want = json!({"connections": [
        {
            "connection_id": "c-1",
            "created": created(0),
            "end_user": {
                "display_name": "Ada\t\u{1}",
                "email": "a@example.com",
                "id": "user \\1",
                "organization": {"display_name": null, "id": "org-1"},
                "tags": {"k": "v"},
            },
            "errors": [],
            "id": internal_id(&h, "c-1").await,
            "metadata": {"a": {"deep": "</script>\u{7f}"}, "z": [1, 2.5, null, true]},
            "provider": "keyed",
            "provider_config_key": "keyed",
            "tags": {"t\"1": "é\n"},
        },
        {
            "connection_id": "c-2",
            "created": created(1_500),
            "end_user": {
                "display_name": null,
                "email": null,
                "id": "user-2",
                "organization": null,
                "tags": {},
            },
            "errors": [],
            "id": internal_id(&h, "c-2").await,
            "metadata": {},
            "provider": "keyed",
            "provider_config_key": "keyed",
            "tags": {"t\"1": "é\n"},
        },
        {
            "connection_id": "c-3",
            "created": created(3_000),
            "end_user": null,
            "errors": [{"log_id": "", "type": "auth"}],
            "id": internal_id(&h, "c-3").await,
            "metadata": {},
            "provider": "keyed",
            "provider_config_key": "keyed",
            "tags": {"t\"1": "é\n"},
        },
    ]});
    assert_eq!(body, want.to_string());
}

#[tokio::test]
async fn the_provider_list_has_exact_bytes() {
    let h = harness_with_catalog(
        Registry::new(),
        "b:\n  display_name: 'B \"quoted\"'\n  auth_mode: OAUTH2\n  categories: [crm, dev-tools]\n  \
         docs: https://b.example.com/docs\na:\n  auth_mode: TBA\n",
    );
    let (content_type, body) = get(&h, "/providers").await;
    assert_eq!(content_type, "application/json");
    let want = json!({"data": [
        {
            "auth_mode": "TBA",
            "categories": [],
            "display_name": "",
            "docs": null,
            "name": "a",
            "supported": false,
        },
        {
            "auth_mode": "OAUTH2",
            "categories": ["crm", "dev-tools"],
            "display_name": "B \"quoted\"",
            "docs": "https://b.example.com/docs",
            "name": "b",
            "supported": true,
        },
    ]});
    assert_eq!(body, want.to_string());
}
