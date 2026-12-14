//! Deeply nested JSON from a caller that is not known must not overflow the
//! stack. The JSON reader limits the depth to 128, but before
//! `serde_json` 1.0.157 a nested `$serde_json::private::RawValue` string
//! started the count again (RUSTSEC-2026-0650). A stack overflow stops the
//! full process, not one request.
//!
//! The tests run on a thread with a 2 MiB stack, the stack of a Tokio
//! worker thread. On a vulnerable `serde_json` the test binary stops with
//! a stack overflow.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use san_mateo::api::MAX_JSON_BODY;
use san_mateo::jwt::Jwt;
use san_mateo::{InboundRequest, NewIntegration, Registry, Secret};

/// The stack of a Tokio worker thread.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// One more layer of the nested input of RUSTSEC-2026-0650 around
/// `nested`. Each layer holds 120 arrays, so the real depth is 120 for each
/// layer.
fn wrap(nested: &str) -> String {
    let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
        .replace('\\', "\\u005c")
        .replace('"', "\\u0022");
    format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#)
}

/// The input with the most layers that fits in `max` bytes.
fn largest_payload(max: usize) -> String {
    let mut nested = wrap("1");
    loop {
        let next = wrap(&nested);
        if next.len() > max {
            return nested;
        }
        nested = next;
    }
}

fn on_worker_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn the_payload_is_deeper_than_the_reader_limit() {
    let body = largest_payload(MAX_JSON_BODY);
    assert!(body.len() <= MAX_JSON_BODY);
    assert!(body.matches("RawValue").count() > 100);
}

#[test]
fn an_unsigned_nested_webhook_body_does_not_overflow_the_stack() {
    on_worker_stack(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let h = common::harness_with_catalog(
                Registry::new(),
                "plain:\n    display_name: Plain\n    auth_mode: OAUTH2\n    \
                 authorization_url: https://plain.example.com/authorize\n    \
                 token_url: https://plain.example.com/token\n",
            );
            h.san
                .create_integration(
                    "dev",
                    NewIntegration {
                        unique_key: "plain".to_owned(),
                        provider: "plain".to_owned(),
                        client_id: Some("id".to_owned()),
                        client_secret: Some(Secret::new("secret")),
                        ..NewIntegration::default()
                    },
                )
                .await
                .unwrap();
            // `POST /webhook/{env}/{key}` reads the body into a JSON value
            // before any signature check.
            let request = InboundRequest {
                headers: BTreeMap::new(),
                query: BTreeMap::new(),
                body: largest_payload(MAX_JSON_BODY).into_bytes(),
            };
            // The reply does not matter. The process must still run.
            let _ = h.san.receive_webhook("dev", "plain", request).await;
        });
    });
}

#[test]
fn a_nested_client_assertion_does_not_overflow_the_stack() {
    on_worker_stack(|| {
        // The token endpoint parses the client assertion before its
        // signature is checked. Its form body is at most 16 KiB.
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let claims = URL_SAFE_NO_PAD.encode(largest_payload(12 * 1024));
        let token = format!("{header}.{claims}.c2ln");
        let _ = Jwt::parse(&token);
    });
}
