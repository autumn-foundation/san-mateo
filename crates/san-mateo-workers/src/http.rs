//! The parts of [`crate::FetchTransport`] that need no Worker.

use san_mateo::transport::TransportError;

/// The methods that `fetch` sends. `worker::Method` turns other names into
/// `GET`, so the transport refuses them first.
pub const METHODS: [&str; 10] = [
    "HEAD", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "REPORT",
];

/// Checks a method name.
///
/// # Errors
///
/// [`TransportError::Invalid`] for a method that `fetch` does not send.
pub fn method(name: &str) -> Result<&'static str, TransportError> {
    METHODS
        .iter()
        .find(|m| m.eq_ignore_ascii_case(name))
        .copied()
        .ok_or_else(|| TransportError::Invalid("bad HTTP method".to_owned()))
}

/// Adds `chunk` to `body`.
///
/// # Errors
///
/// [`TransportError::BodyTooLarge`] when the body would pass `max`.
pub fn push_chunk(body: &mut Vec<u8>, chunk: &[u8], max: usize) -> Result<(), TransportError> {
    if body.len() + chunk.len() > max {
        return Err(TransportError::BodyTooLarge);
    }
    body.extend_from_slice(chunk);
    Ok(())
}

/// Returns `true` when a `Content-Length` is over `max`.
#[must_use]
pub fn too_long(content_length: Option<&str>, max: usize) -> bool {
    content_length
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > max as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_are_checked_without_case() {
        assert_eq!(method("post").unwrap(), "POST");
        assert_eq!(method("GET").unwrap(), "GET");
        assert!(matches!(
            method("BAD METHOD"),
            Err(TransportError::Invalid(_))
        ));
        assert!(matches!(
            method("PROPFIND"),
            Err(TransportError::Invalid(_))
        ));
    }

    #[test]
    fn the_body_cap_holds() {
        let mut body = Vec::new();
        push_chunk(&mut body, b"abc", 4).unwrap();
        assert!(matches!(
            push_chunk(&mut body, b"de", 4),
            Err(TransportError::BodyTooLarge)
        ));
        assert_eq!(body, b"abc");
        push_chunk(&mut body, b"d", 4).unwrap();
        assert_eq!(body, b"abcd");
    }

    #[test]
    fn content_length_over_the_cap_is_too_long() {
        assert!(too_long(Some("5"), 4));
        assert!(!too_long(Some("4"), 4));
        assert!(!too_long(Some("x"), 4));
        assert!(!too_long(None, 4));
    }
}
