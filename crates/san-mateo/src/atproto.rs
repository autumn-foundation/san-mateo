//! AT Protocol identity: the rules, with no I/O. See ADR 0066.
//!
//! - Handles, and the DID that a handle names (DNS TXT or HTTPS).
//! - DIDs of the methods `plc` and `web`, and their DID documents.
//! - The server of an account (its PDS).
//!
//! A handle is a claim until the DID document names the same handle. A
//! server is a claim until the DID document names it. The service checks
//! both directions.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::discovery::{ServerMetadata, same_issuer};

/// The scope that each AT Protocol session has.
pub const ATPROTO_SCOPE: &str = "atproto";
/// The public directory of `did:plc` documents.
pub const PLC_DIRECTORY: &str = "https://plc.directory";
/// The DNS-over-HTTPS resolver with a JSON reply for the TXT records of
/// handles.
pub const DNS_RESOLVER: &str = "https://cloudflare-dns.com/dns-query";

/// The longest name in DNS.
const MAX_NAME: usize = 253;
/// The start of the name of the TXT record of a handle.
const TXT_LABEL: &str = "_atproto.";
/// The start of the value of the TXT record of a handle.
const TXT_PREFIX: &str = "did=";
/// The TXT record type in a DNS reply.
const TXT_TYPE: u64 = 16;
/// The last labels that the handle specification refuses.
const REFUSED_TLDS: [&str; 8] = [
    "alt",
    "arpa",
    "example",
    "internal",
    "invalid",
    "local",
    "localhost",
    "onion",
];

/// Returns `true` for a host name that a handle or a `did:web` can have.
fn is_handle(s: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let Some((_, tld)) = s.rsplit_once('.') else {
        return false;
    };
    s.len() <= MAX_NAME
        && s.split('.').all(label)
        && !tld.starts_with(|c: char| c.is_ascii_digit())
        && !REFUSED_TLDS.contains(&tld)
}

/// The permanent id of an account: a `did:plc` or a `did:web`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Did(String);

impl TryFrom<String> for Did {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s).ok_or("not a did:plc or a did:web")
    }
}

impl From<Did> for String {
    fn from(did: Did) -> Self {
        did.0
    }
}

impl Did {
    /// Reads a DID. `None` for a wrong form and for another method.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let plc =
            |id: &str| id.len() == 24 && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
        let ok = s.strip_prefix("did:plc:").is_some_and(plc)
            || s.strip_prefix("did:web:").is_some_and(is_handle);
        ok.then(|| Self(s.to_owned()))
    }

    /// Returns the DID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the URL of the DID document. `directory` serves the
    /// documents of `did:plc`.
    #[must_use]
    pub fn document_url(&self, directory: &str) -> String {
        self.0.strip_prefix("did:web:").map_or_else(
            || format!("{}/{}", directory.trim_end_matches('/'), self.0),
            |host| format!("https://{host}/.well-known/did.json"),
        )
    }
}

impl std::fmt::Display for Did {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the end user gave to find the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identifier {
    /// A handle, in lower case and with no `@`.
    Handle(String),
    /// A DID.
    Did(Did),
    /// The URL of a server: a PDS or its sign-in server. The end user picks
    /// the account there.
    Server(Url),
}

impl Identifier {
    /// Reads the text of an end user. `None` when it has none of the forms.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.starts_with("did:") {
            return Did::parse(text).map(Self::Did);
        }
        if text.contains("://") {
            return server_url(text).map(Self::Server);
        }
        let handle = text.strip_prefix('@').unwrap_or(text).to_ascii_lowercase();
        is_handle(&handle).then_some(Self::Handle(handle))
    }
}

/// Reads the URL of a server: a scheme, a host and an optional port only.
/// The caller checks the scheme and the host against the proxy settings.
fn server_url(text: &str) -> Option<Url> {
    Url::parse(text).ok().filter(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host().is_some()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none()
    })
}

/// Returns the DNS-over-HTTPS URL of the TXT record of a handle. `None` for
/// a handle that is too long for DNS.
#[must_use]
pub fn txt_url(resolver: &str, handle: &str) -> Option<String> {
    let name = format!("{TXT_LABEL}{handle}");
    let sep = if resolver.contains('?') { '&' } else { '?' };
    (name.len() <= MAX_NAME).then(|| format!("{resolver}{sep}name={name}&type=TXT"))
}

/// Returns the URL at which the host of a handle can name its DID.
#[must_use]
pub fn handle_url(handle: &str) -> String {
    format!("https://{handle}/.well-known/atproto-did")
}

/// The DID in the TXT records of a handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxtDid {
    /// No record names a DID.
    Missing,
    /// The records name one DID.
    Found(Did),
    /// The records name more than one DID, so none is right.
    Conflict,
}

/// Joins the quoted strings of a TXT record. A value with no quotes stays
/// as it is.
fn txt_value(data: &str) -> String {
    if !data.starts_with('"') {
        return data.to_owned();
    }
    // The text between the strings (a space) has an even index.
    data.split('"').skip(1).step_by(2).collect()
}

/// Reads the JSON reply of a DNS-over-HTTPS resolver.
#[must_use]
pub fn txt_did(reply: &Value) -> TxtDid {
    let mut found = TxtDid::Missing;
    let answers = reply.get("Answer").and_then(Value::as_array);
    for answer in answers.into_iter().flatten() {
        if answer.get("type").and_then(Value::as_u64) != Some(TXT_TYPE) {
            continue;
        }
        let did = answer
            .get("data")
            .and_then(Value::as_str)
            .map(txt_value)
            .and_then(|v| v.strip_prefix(TXT_PREFIX).and_then(Did::parse));
        let Some(did) = did else { continue };
        match &found {
            TxtDid::Found(first) if *first != did => return TxtDid::Conflict,
            _ => found = TxtDid::Found(did),
        }
    }
    found
}

/// The parts of a DID document that a sign-in needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidDocument {
    /// The handle that the account claims.
    pub handle: Option<String>,
    /// The origin of the server of the account.
    pub pds: Option<String>,
}

impl DidDocument {
    /// Reads the document of `did`. `None` when it is for another DID.
    #[must_use]
    pub fn read(doc: &Value, did: &Did) -> Option<Self> {
        if doc.get("id").and_then(Value::as_str) != Some(did.as_str()) {
            return None;
        }
        let list = |name: &str| {
            doc.get(name)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        };
        let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_owned);
        // The first valid handle is the claim. The others do not count.
        let handle = list("alsoKnownAs")
            .filter_map(Value::as_str)
            .filter_map(|uri| uri.strip_prefix("at://"))
            .map(str::to_ascii_lowercase)
            .find(|h| is_handle(h));
        let full_id = format!("{did}#atproto_pds");
        let pds = list("service")
            .find(|s| {
                text(s, "id").is_some_and(|id| id == "#atproto_pds" || id == full_id)
                    && text(s, "type").as_deref() == Some("AtprotoPersonalDataServer")
            })
            .and_then(|s| text(s, "serviceEndpoint"))
            .and_then(|u| server_url(&u))
            .map(|u| u.origin().ascii_serialization());
        Some(Self { handle, pds })
    }
}

/// Returns what a sign-in server does not have of the OAuth profile of AT
/// Protocol. `None`: the server is good. The service checks the URLs, the
/// issuer and PKCE.
#[must_use]
pub fn server_problem(meta: &ServerMetadata) -> Option<&'static str> {
    let has = |list: &Option<Vec<String>>, value: &str| list.iter().flatten().any(|v| v == value);
    let origin = Url::parse(&meta.issuer)
        .is_ok_and(|u| same_issuer(&u.origin().ascii_serialization(), &meta.issuer));
    [
        (origin, "is not an issuer with no path"),
        (
            has(&meta.scopes_supported, ATPROTO_SCOPE),
            "does not have the atproto scope",
        ),
        (
            has(&meta.dpop_signing_alg_values_supported, "ES256"),
            "does not take DPoP proofs with ES256",
        ),
        (
            has(
                &meta.token_endpoint_auth_methods_supported,
                "private_key_jwt",
            ) && has(
                &meta.token_endpoint_auth_signing_alg_values_supported,
                "ES256",
            ),
            "does not take client assertions with ES256",
        ),
        (
            meta.authorization_response_iss_parameter_supported == Some(true),
            "does not send iss in its callbacks",
        ),
        (
            meta.client_id_metadata_document_supported == Some(true),
            "does not read client documents",
        ),
    ]
    .iter()
    .find(|(ok, _)| !ok)
    .map(|(_, problem)| *problem)
}

/// Returns the scopes with [`ATPROTO_SCOPE`] first and each scope one time.
/// An authorization server refuses a session with no `atproto` scope, and a
/// client document with a scope two times.
#[must_use]
pub fn with_atproto(scopes: Vec<String>) -> Vec<String> {
    let mut out = vec![ATPROTO_SCOPE.to_owned()];
    for scope in scopes {
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    out
}

/// Returns `true` when the scope list of a token reply has
/// [`ATPROTO_SCOPE`].
#[must_use]
pub fn has_atproto(scope: Option<&str>) -> bool {
    scope.is_some_and(|s| s.split_whitespace().any(|s| s == ATPROTO_SCOPE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    const PLC: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";

    fn did(s: &str) -> Did {
        Did::parse(s).unwrap()
    }

    #[test]
    fn handles_follow_the_specification() {
        // The examples of the handle specification.
        for (text, want) in [
            ("jay.bsky.social", "jay.bsky.social"),
            ("8.cn", "8.cn"),
            ("name.t--t", "name.t--t"),
            ("XX.LCS.MIT.EDU", "xx.lcs.mit.edu"),
            ("a.co", "a.co"),
            (
                "xn--fiqa61au8b7zsevnm8ak20mc4a87e.xn--fiqs8s",
                "xn--fiqa61au8b7zsevnm8ak20mc4a87e.xn--fiqs8s",
            ),
            (" @Alice.Example.com ", "alice.example.com"),
        ] {
            let got = Identifier::parse(text);
            assert_eq!(got, Some(Identifier::Handle(want.to_owned())), "{text}");
        }
        for bad in [
            "",
            "@",
            "jo@hn.test",
            "💩.test",
            "john..test",
            "xn--bcher-.tld",
            "john.0",
            "cn.8",
            "www.masełkowski.pl.com",
            "org",
            "name.org.",
            ".name.org",
            "laptop.local",
            "blah.arpa",
            "handle.invalid",
            "me@example.com",
            "a.com/x",
            "a.com:443",
            "127.0.0.1",
        ] {
            assert_eq!(Identifier::parse(bad), None, "{bad}");
        }
        assert!(!is_handle(&format!("{}.com", "a".repeat(64))));
        assert!(!is_handle(&format!("{}com", "a.".repeat(126))));
    }

    #[test]
    fn dids_have_one_of_two_methods() {
        for good in [PLC, "did:web:user.example.com"] {
            assert_eq!(did(good).as_str(), good);
            assert_eq!(did(good).to_string(), good);
            assert_eq!(Identifier::parse(good), Some(Identifier::Did(did(good))));
        }
        for bad in [
            "did:method:val:two",
            "did:key:zQ3shZc2QzApp2oymGvQbzP8eKheVshBHbU4ZYjeXqwSKEn6N",
            "DID:plc:ewvi7nxzyoun6zhxrhs64oiz",
            "did:plc:ewvi7nxzyoun6zhxrhs64oi",
            "did:plc:ewvi7nxzyoun6zhxrhs64oi1",
            "did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",
            "did:plc:../../../etc/passwd/////",
            "did:web:example.com:user:alice",
            "did:web:localhost%3A3000",
            "did:web:localhost",
            "did:web:10.0.0.1",
            "did:web:",
        ] {
            assert_eq!(Did::parse(bad), None, "{bad}");
            assert_eq!(Identifier::parse(bad), None, "{bad}");
        }
        assert_eq!(
            did(PLC).document_url("https://plc.directory/"),
            format!("https://plc.directory/{PLC}")
        );
        assert_eq!(
            did("did:web:user.example.com").document_url(PLC_DIRECTORY),
            "https://user.example.com/.well-known/did.json"
        );
    }

    #[test]
    fn a_server_is_an_origin() {
        assert!(matches!(
            Identifier::parse("https://pds.example.com"),
            Some(Identifier::Server(u)) if u.as_str() == "https://pds.example.com/"
        ));
        for bad in [
            "https://pds.example.com/xrpc",
            "https://pds.example.com/?a=1",
            "https://pds.example.com/#a",
            "https://u:p@pds.example.com",
            "ftp://pds.example.com",
            "https://",
        ] {
            assert_eq!(Identifier::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn txt_records_name_one_did() {
        let answer = |kind: u64, data: &str| json!({"name": "x", "type": kind, "data": data});
        let reply = |a: Vec<Value>| json!({"Status": 0, "Answer": a});
        let quoted = format!("\"did={PLC}\"");
        let found = TxtDid::Found(did(PLC));
        assert_eq!(txt_did(&reply(vec![answer(16, &quoted)])), found);
        // Some resolvers give no quotes. A long value has more strings.
        assert_eq!(
            txt_did(&reply(vec![answer(16, &format!("did={PLC}"))])),
            found
        );
        assert_eq!(
            txt_did(&reply(vec![answer(
                16,
                "\"did=did:plc:ewvi7nxz\" \"youn6zhxrhs64oiz\""
            )])),
            found
        );
        // Other records do not count, and the same DID two times is one DID.
        assert_eq!(
            txt_did(&reply(vec![
                answer(5, "alias.example.com."),
                answer(16, "\"v=spf1 -all\""),
                answer(16, "\"did=not-a-did\""),
                answer(16, &quoted),
                answer(16, &quoted),
            ])),
            found
        );
        assert_eq!(
            txt_did(&reply(vec![
                answer(16, &quoted),
                answer(16, "\"did=did:web:evil.example.com\""),
            ])),
            TxtDid::Conflict
        );
        for none in [json!({"Status": 3}), json!([]), reply(vec![])] {
            assert_eq!(txt_did(&none), TxtDid::Missing);
        }
    }

    #[test]
    fn the_txt_url_fits_in_dns() {
        assert_eq!(
            txt_url(DNS_RESOLVER, "a.example.com").as_deref(),
            Some("https://cloudflare-dns.com/dns-query?name=_atproto.a.example.com&type=TXT")
        );
        assert_eq!(
            txt_url("https://dns.example.com/r?key=1", "a.co").as_deref(),
            Some("https://dns.example.com/r?key=1&name=_atproto.a.co&type=TXT")
        );
        let long = format!("{}com", "a.".repeat(125));
        assert!(is_handle(&long));
        assert_eq!(txt_url(DNS_RESOLVER, &long), None);
        assert_eq!(handle_url("a.co"), "https://a.co/.well-known/atproto-did");
    }

    #[test]
    fn a_did_document_gives_the_handle_and_the_server() {
        let me = did(PLC);
        let doc = json!({
            "id": PLC,
            "alsoKnownAs": ["https://x.example.com", "at://not a handle", "at://Alice.example.com", "at://b.example.com"],
            "service": [
                {"id": "#other", "type": "Other", "serviceEndpoint": {"a": "b"}},
                {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://PDS.example.com:443"},
                {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://second.example.com"},
            ],
        });
        let got = DidDocument::read(&doc, &me).unwrap();
        assert_eq!(got.handle.as_deref(), Some("alice.example.com"));
        assert_eq!(got.pds.as_deref(), Some("https://pds.example.com"));
        assert_eq!(DidDocument::read(&doc, &did("did:web:b.example.com")), None);
        // The full form of the id. A path is not permitted.
        let service = |id: &str, url: &str| {
            let doc = json!({"id": PLC, "service": [
                {"id": id, "type": "AtprotoPersonalDataServer", "serviceEndpoint": url}]});
            DidDocument::read(&doc, &me).unwrap().pds
        };
        let full = format!("{PLC}#atproto_pds");
        assert!(service(&full, "https://pds.example.com").is_some());
        assert!(
            service(
                "did:web:b.example.com#atproto_pds",
                "https://pds.example.com"
            )
            .is_none()
        );
        assert!(service(&full, "https://pds.example.com/x").is_none());
        let empty = DidDocument::read(&json!({"id": PLC}), &me).unwrap();
        assert_eq!((empty.handle, empty.pds), (None, None));
    }

    #[test]
    fn scopes_have_atproto_one_time() {
        let list = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(with_atproto(vec![]), ["atproto"]);
        assert_eq!(with_atproto(list("a atproto b a")), ["atproto", "a", "b"]);
        assert!(has_atproto(Some("a atproto")));
        for bad in [None, Some(""), Some("atproto2"), Some("transition:generic")] {
            assert!(!has_atproto(bad));
        }
    }

    proptest! {
        #[test]
        fn no_text_makes_a_panic_or_a_strange_url(s in "\\PC{0,60}") {
            match Identifier::parse(&s) {
                Some(Identifier::Handle(h)) => {
                    let u = Url::parse(&handle_url(&h)).unwrap();
                    prop_assert_eq!(u.host_str(), Some(h.as_str()));
                }
                Some(Identifier::Did(d)) => {
                    prop_assert!(Url::parse(&d.document_url(PLC_DIRECTORY)).is_ok());
                }
                _ => {}
            }
            let _ = txt_value(&s);
        }

        #[test]
        fn a_web_did_goes_only_to_its_own_host(h in "[a-z0-9.:%/@#?-]{1,30}") {
            if let Some(d) = Did::parse(&format!("did:web:{h}")) {
                let u = Url::parse(&d.document_url(PLC_DIRECTORY)).unwrap();
                prop_assert_eq!(u.host_str(), Some(h.as_str()));
                prop_assert_eq!(u.path(), "/.well-known/did.json");
            }
        }
    }
}
