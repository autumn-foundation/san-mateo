//! `ReqwestTransport` against a local HTTP server (AC10, AC12).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use san_mateo::transport::{
    HttpRequest, HttpTransport, ReqwestTransport, TransportConfig, TransportError,
};

async fn serve() -> String {
    let app = Router::new()
        .route(
            "/echo",
            post(|headers: HeaderMap, body: String| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                ([("x-seen-auth", auth)], format!("got:{body}"))
            }),
        )
        .route(
            "/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [("location", "http://127.0.0.1:1/stolen")],
                )
                    .into_response()
            }),
        )
        .route(
            "/length",
            any(|headers: HeaderMap| async move {
                headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none")
                    .to_owned()
            }),
        )
        .route("/big", get(|| async { "x".repeat(10_000) }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn transport(max_body_bytes: usize) -> ReqwestTransport {
    ReqwestTransport::new(TransportConfig {
        timeout: Duration::from_millis(800),
        connect_timeout: Duration::from_millis(500),
        max_body_bytes,
    })
    .unwrap()
}

#[tokio::test]
async fn sends_method_headers_and_body() {
    let base = serve().await;
    let t = transport(1024);
    let res = t
        .send(
            HttpRequest::new("POST", format!("{base}/echo"))
                .header("Authorization", "Bearer tok")
                .body(b"hello".to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"got:hello");
    assert_eq!(res.header_value("x-seen-auth"), Some("Bearer tok"));
}

/// `http` 1.6 refuses text that is not ASCII in `HeaderValue::from_str`.
/// RFC 9110, section 5.5 permits these bytes, and `http` 1.5 sent them.
/// Google and others answer 411 to a write with no `Content-Length`.
/// RFC 9110, section 8.6.
#[tokio::test]
async fn a_write_with_no_body_has_a_content_length() {
    let base = serve().await;
    let t = transport(1024);
    for (method, length) in [
        ("POST", "0"),
        ("PUT", "0"),
        ("PATCH", "0"),
        ("GET", "none"),
        ("DELETE", "none"),
    ] {
        let res = t
            .send(HttpRequest::new(method, format!("{base}/length")))
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&res.body), length, "{method}");
    }
}

#[tokio::test]
async fn sends_a_header_value_that_is_not_ascii() {
    let app = Router::new().route(
        "/name",
        post(|headers: HeaderMap| async move { headers["x-name"].as_bytes().to_vec() }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let t = transport(1024);
    let post = |value: &str| {
        t.send(HttpRequest::new("POST", format!("http://{addr}/name")).header("x-name", value))
    };
    assert_eq!(post("résumé").await.unwrap().body, "résumé".as_bytes());
    assert!(
        matches!(post("a\r\nb: c").await, Err(TransportError::Invalid(_))),
        "a control character stays out"
    );
}

#[tokio::test]
async fn never_follows_redirects() {
    let base = serve().await;
    let res = transport(1024)
        .send(HttpRequest::new("GET", format!("{base}/redirect")))
        .await
        .unwrap();
    assert_eq!(res.status, 302);
    assert_eq!(
        res.header_value("location"),
        Some("http://127.0.0.1:1/stolen")
    );
}

#[tokio::test]
async fn caps_the_body_and_times_out() {
    let base = serve().await;
    assert_eq!(
        transport(1_000)
            .send(HttpRequest::new("GET", format!("{base}/big")))
            .await,
        Err(TransportError::BodyTooLarge)
    );
    assert_eq!(
        transport(20_000)
            .send(HttpRequest::new("GET", format!("{base}/big")))
            .await
            .unwrap()
            .body
            .len(),
        10_000
    );
    assert_eq!(
        transport(1_000)
            .send(HttpRequest::new("GET", format!("{base}/slow")))
            .await,
        Err(TransportError::Timeout)
    );
}
