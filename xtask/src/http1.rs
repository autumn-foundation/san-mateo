//! A small HTTP/1.0 client for loopback servers.
//!
//! The smoke check talks to an app on `127.0.0.1`. A general client reads
//! the proxy variables of the environment, and a proxy must not see the
//! secret key of the check. This client opens a TCP connection to the
//! loopback address itself. It refuses every other host.
//!
//! HTTP/1.0 has no chunked encoding and no keep-alive, so the body is all
//! bytes after the head, up to the end of the stream.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use smop::prelude::*;

/// A loopback URL: a port and a path with its query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// The TCP port.
    pub port: u16,
    /// The path and the query, with the leading `/`.
    pub path: String,
}

impl Url {
    /// Parses `http://127.0.0.1:<port>/<path>`. Any other scheme or host is
    /// an error.
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("http://127.0.0.1:")
            .with_context(|| format!("not a loopback http URL: {url}"))?;
        let (port, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let port = port
            .parse()
            .with_context(|| format!("bad port in URL: {url}"))?;
        Ok(Self {
            port,
            path: path.to_string(),
        })
    }
}

/// One response: the status code and the body as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body, with invalid UTF-8 replaced.
    pub body: String,
}

/// Parses a raw HTTP/1.x response.
pub fn parse_response(raw: &[u8]) -> Result<Response> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .context("the response has no end of head")?;
    let status_line = head.lines().next().unwrap_or_default();
    let mut words = status_line.split_whitespace();
    let version = words.next().unwrap_or_default();
    ensure!(
        version.starts_with("HTTP/1."),
        "not an HTTP/1 status line: {status_line}"
    );
    let status = words
        .next()
        .and_then(|code| code.parse().ok())
        .with_context(|| format!("no status code in: {status_line}"))?;
    Ok(Response {
        status,
        body: body.to_string(),
    })
}

/// Renders one request. `headers` are `name: value` lines.
pub fn render_request(method: &str, url: &Url, headers: &[String], body: Option<&str>) -> String {
    let mut out = format!(
        "{method} {} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n",
        url.path, url.port
    );
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    if let Some(body) = body {
        write!(out, "Content-Length: {}\r\n", body.len()).ok();
    }
    out.push_str("\r\n");
    if let Some(body) = body {
        out.push_str(body);
    }
    out
}

/// Sends one request and reads the whole response. Each read and write
/// waits at most `timeout`.
pub fn send(
    method: &str,
    url: &str,
    headers: &[String],
    body: Option<&str>,
    timeout: Duration,
) -> Result<Response> {
    let url = Url::parse(url)?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, url.port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(render_request(method, &url, headers, body).as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    parse_response(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_loopback_url_parses() {
        let url = Url::parse("http://127.0.0.1:8080/a/b?c=d").unwrap();
        assert_eq!(url.port, 8080);
        assert_eq!(url.path, "/a/b?c=d");
        assert_eq!(Url::parse("http://127.0.0.1:9").unwrap().path, "/");
    }

    #[test]
    fn another_host_is_refused() {
        assert!(Url::parse("http://example.com/").is_err());
        assert!(Url::parse("https://127.0.0.1:1/").is_err());
        assert!(Url::parse("http://127.0.0.1:x/").is_err());
    }

    #[test]
    fn a_response_parses() {
        let raw = b"HTTP/1.0 201 Created\r\ncontent-type: text/plain\r\n\r\nhi\r\n\r\nthere";
        let res = parse_response(raw).unwrap();
        assert_eq!(res.status, 201);
        assert_eq!(res.body, "hi\r\n\r\nthere");
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"SPDY 200\r\n\r\n").is_err());
    }

    #[test]
    fn a_request_has_its_length_and_headers() {
        let url = Url::parse("http://127.0.0.1:1/p").unwrap();
        let text = render_request("POST", &url, &["a: b".into()], Some("{}"));
        assert_eq!(
            text,
            "POST /p HTTP/1.0\r\nHost: 127.0.0.1:1\r\na: b\r\nContent-Length: 2\r\n\r\n{}"
        );
    }

    #[test]
    fn a_round_trip_reads_the_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 512];
            let n = conn.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            conn.write_all(b"HTTP/1.0 404 Not Found\r\n\r\nnope")
                .unwrap();
            request
        });
        let res = send(
            "GET",
            &format!("http://127.0.0.1:{port}/x"),
            &[],
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(res.status, 404);
        assert_eq!(res.body, "nope");
        assert!(server.join().unwrap().starts_with("GET /x HTTP/1.0\r\n"));
    }
}
