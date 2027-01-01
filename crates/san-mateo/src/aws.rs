//! AWS Signature Version 4 and the STS calls of the `AWS_SIGV4` mode
//! (ADR 0065). Pure functions: the service sends the requests.
//!
//! AWS has no bearer token. The secret key signs each request, and the
//! signature covers the host, the path, the query, the body and the time. The
//! secret key never goes upstream.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::error::{Error, Result};
use crate::provider::{AuthMode, AwsSigning, Provider};
use crate::secret::Secret;
use crate::template;
use crate::transport::HttpRequest;
use crate::webhook::hmac_sha256;

/// The life that San Mateo asks for: one hour. It is the longest life when
/// the caller is itself a role (role chaining).
pub const ROLE_SESSION_SECS: u32 = 3600;

/// Characters that AWS does not encode: letters, digits and `-._~`.
const STRICT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// [`STRICT`], and `/` stays too.
const STRICT_PATH: &AsciiSet = &STRICT.remove(b'/');

/// Headers that only the signer sets. A caller value would break the
/// signature or change the identity.
const SIGNER_HEADERS: [&str; 4] = [
    "authorization",
    "x-amz-content-sha256",
    "x-amz-date",
    "x-amz-security-token",
];

/// Signs requests for one service in one region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The access key id.
    pub access_key_id: String,
    /// The secret access key.
    pub secret_access_key: Secret,
    /// The session token of temporary keys.
    pub session_token: Option<Secret>,
    /// The region, for example `us-east-1`.
    pub region: String,
    /// The signing name of the service, for example `s3`.
    pub service: String,
}

impl Signer {
    /// Signs `req` at the time `now`. It sets `Authorization`,
    /// `X-Amz-Date`, `X-Amz-Content-Sha256` and, for temporary keys,
    /// `X-Amz-Security-Token`. It writes the query in the encoding that AWS
    /// signs, with the same names and values.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a URL that does not parse.
    pub fn sign(&self, mut req: HttpRequest, now: DateTime<Utc>) -> Result<HttpRequest> {
        let mut url = Url::parse(&req.url)
            .map_err(|_| Error::Invalid("the AWS URL is not valid".to_owned()))?;
        let query = canonical_query(&url);
        url.set_fragment(None);
        url.set_query((!query.is_empty()).then_some(query.as_str()));
        let payload = hex::encode(Sha256::digest(&req.body));
        req.headers
            .retain(|(k, _)| !SIGNER_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)));
        req = req
            .header("x-amz-content-sha256", &payload)
            .header("x-amz-date", now.format("%Y%m%dT%H%M%SZ").to_string());
        if let Some(token) = self.session_token.as_ref().filter(|t| !t.is_empty()) {
            req = req.header("x-amz-security-token", token.expose());
        }
        let auth = self.authorization(&req.method, &url, &req.headers, &payload, now)?;
        req.url = url.into();
        Ok(req.header("authorization", auth))
    }

    /// The `Authorization` value. It signs `host`, `content-type`, `range`
    /// and each `x-amz-*` header.
    fn authorization(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        payload: &str,
        now: DateTime<Utc>,
    ) -> Result<String> {
        let host = url
            .host_str()
            .ok_or_else(|| Error::Invalid("the AWS URL has no host".to_owned()))?;
        // `Url` drops a default port, as the client does.
        let port = url.port().map_or_else(String::new, |p| format!(":{p}"));
        let mut signed =
            std::collections::BTreeMap::from([("host".to_owned(), format!("{host}{port}"))]);
        for (name, value) in headers {
            let name = name.to_ascii_lowercase();
            if name.starts_with("x-amz-") || name == "content-type" || name == "range" {
                let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
                signed
                    .entry(name)
                    .and_modify(|v| {
                        v.push(',');
                        v.push_str(&value);
                    })
                    .or_insert(value);
            }
        }
        let names = signed.keys().cloned().collect::<Vec<_>>().join(";");
        let mut canonical = format!(
            "{method}\n{}\n{}\n",
            self.canonical_path(url.path()),
            url.query().unwrap_or_default()
        );
        for (name, value) in &signed {
            // A write to a `String` cannot fail.
            let _ = writeln!(canonical, "{name}:{value}");
        }
        let _ = write!(canonical, "\n{names}\n{payload}");

        let day = now.format("%Y%m%d").to_string();
        let scope = format!("{day}/{}/{}/aws4_request", self.region, self.service);
        let text = format!(
            "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
            now.format("%Y%m%dT%H%M%SZ"),
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
        let root = format!("AWS4{}", self.secret_access_key.expose());
        let key = [&day, &self.region, &self.service, "aws4_request"]
            .iter()
            .fold(root.into_bytes(), |key, part| {
                hmac_sha256(&key, part.as_bytes()).to_vec()
            });
        Ok(format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
            self.access_key_id,
            hex::encode(hmac_sha256(&key, text.as_bytes()))
        ))
    }

    /// The path that AWS signs. S3 encodes the object key one time. Each
    /// other service encodes the path of the request again and drops empty
    /// segments.
    fn canonical_path(&self, path: &str) -> String {
        if self.service.starts_with("s3") {
            let raw: Vec<u8> = percent_decode_str(path).collect();
            return percent_encode(&raw, STRICT_PATH).to_string();
        }
        let mut out = String::new();
        for segment in path.split('/').filter(|s| !s.is_empty()) {
            out.push('/');
            out.extend(percent_encode(segment.as_bytes(), STRICT));
        }
        if out.is_empty() || path.ends_with('/') {
            out.push('/');
        }
        out
    }
}

/// The query in the AWS form: strict encoding, sorted by name and value.
fn canonical_query(url: &Url) -> String {
    let encode = |s: &str| percent_encode(s.as_bytes(), STRICT).to_string();
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (encode(&k), encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// How `provider` signs its calls: its `aws_sigv4` block, or the defaults
/// for `auth_mode: AWS_SIGV4`. `None` when it does not use this signature.
#[must_use]
pub fn signing(provider: &Provider) -> Option<AwsSigning> {
    provider
        .aws_sigv4
        .clone()
        .or_else(|| (provider.auth_mode == AuthMode::AwsSigV4).then(AwsSigning::default))
}

/// Makes the signer of a connection. `vars` has `connectionConfig` and
/// `credentials`. `None` when `provider` does not use this signature.
///
/// # Errors
///
/// [`Error::Template`] for a missing value, [`Error::Invalid`] for a region
/// or a service with other characters than `a-z`, `0-9` and `-`.
pub fn signer(provider: &Provider, vars: &Value) -> Result<Option<Signer>> {
    let Some(cfg) = signing(provider) else {
        return Ok(None);
    };
    let read =
        |t: &Option<String>, default: &str| template::render(t.as_deref().unwrap_or(default), vars);
    let name = |what: &str, value: String| {
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if value.bytes().all(plain) {
            Ok(value)
        } else {
            Err(Error::Invalid(format!(
                "the AWS {what} must have only a-z, 0-9 and -"
            )))
        }
    };
    Ok(Some(Signer {
        access_key_id: read(&cfg.access_key_id, "${credentials.access_key_id}")?,
        secret_access_key: Secret::new(read(
            &cfg.secret_access_key,
            "${credentials.secret_access_key}",
        )?),
        session_token: template::lookup(vars, "credentials.session_token")
            .and_then(Value::as_str)
            .map(Secret::new),
        region: name("region", read(&cfg.region, "${connectionConfig.region}")?)?,
        service: name(
            "service",
            read(
                &cfg.service,
                "${connectionConfig.signing_name} || ${connectionConfig.service}",
            )?,
        )?,
    }))
}

/// Reads the Nango form of an AWS signature: the header template
/// `${awsSigV4(<access key id>, <secret>, <region>, <service>[, <host>])}`.
/// The host is always the host of the request, so the last value is not
/// used.
pub(crate) fn from_header_template(template: &str) -> Option<AwsSigning> {
    let args = template
        .trim()
        .strip_prefix("${awsSigV4(")?
        .strip_suffix(")}")?;
    let args: Vec<&str> = args.split(',').map(str::trim).collect();
    let [id, secret, region, service, ..] = args.as_slice() else {
        return None;
    };
    let own = |s: &&str| Some((*s).to_owned());
    Some(AwsSigning {
        access_key_id: own(id),
        secret_access_key: own(secret),
        region: own(region),
        service: own(service),
    })
}

/// The first words of the actions that change nothing.
const READ_WORDS: [&str; 3] = ["Get", "List", "Describe"];

/// Parts of the names of `Get` actions that give new credentials, for
/// example `GetSessionToken` and `GetClusterCredentials`. The holder of such
/// credentials can write, with no San Mateo between.
const CREDENTIAL_PARTS: [&str; 2] = ["Token", "ClusterCredentials"];

/// `true` for the name of a Query API action that changes nothing and gives
/// no credentials. A name that San Mateo does not know is not a read.
#[must_use]
pub fn is_read_action(action: &str) -> bool {
    READ_WORDS.iter().any(|word| {
        action
            .strip_prefix(word)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
    }) && !CREDENTIAL_PARTS.iter().any(|part| action.contains(part))
}

/// `true` for a host of AWS. An S3-compatible store has another host, and
/// STS does not know its keys.
#[must_use]
pub fn is_aws_host(host: &str) -> bool {
    [".amazonaws.com", ".amazonaws.com.cn"]
        .iter()
        .any(|s| host.ends_with(s))
}

/// The region of STS for the partition of `region`, or of a role ARN.
///
/// The keys of a partition work only there. In the main partition it is
/// `us-east-1`, which each account has on. A tenant can use a region that is
/// off in the account of the owner, and STS refuses the owner there. The
/// token of a regional endpoint works in each region.
#[must_use]
pub fn sts_region(region_or_arn: &str) -> &'static str {
    if region_or_arn.starts_with("cn-") || region_or_arn.starts_with("arn:aws-cn:") {
        "cn-north-1"
    } else if region_or_arn.starts_with("us-gov-") || region_or_arn.starts_with("arn:aws-us-gov:") {
        "us-gov-west-1"
    } else {
        "us-east-1"
    }
}

/// `true` for an IAM role ARN.
#[must_use]
pub fn is_role_arn(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    let mut next = || parts.next().unwrap_or_default();
    let (prefix, partition, service, region, account, resource) =
        (next(), next(), next(), next(), next(), next());
    prefix == "arn"
        && matches!(partition, "aws" | "aws-cn" | "aws-us-gov")
        && service == "iam"
        && region.is_empty()
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && arn.len() <= 2048
        && resource.strip_prefix("role/").is_some_and(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
        })
}

/// The name of the role session. `CloudTrail` of the tenant shows it, so it
/// holds the connection id. AWS permits 2 to 64 characters.
#[must_use]
pub fn role_session_name(connection_id: &str) -> String {
    let id = connection_id.chars().map(|c| {
        if c.is_ascii_alphanumeric() || "+=,.@_-".contains(c) {
            c
        } else {
            '-'
        }
    });
    "san-mateo-".chars().chain(id).take(64).collect()
}

fn sts_request(region: &str, params: &[(&str, &str)]) -> HttpRequest {
    let suffix = if region.starts_with("cn-") { ".cn" } else { "" };
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Version", "2011-06-15")
        .extend_pairs(params)
        .finish();
    HttpRequest::new(
        "POST",
        format!("https://sts.{region}.amazonaws.com{suffix}/"),
    )
    .header("content-type", "application/x-www-form-urlencoded")
    .header("user-agent", crate::oauth2::USER_AGENT)
    .body(body.into_bytes())
}

/// The STS `AssumeRole` request, not signed.
#[must_use]
pub fn assume_role_request(
    region: &str,
    role_arn: &str,
    session_name: &str,
    external_id: Option<&str>,
) -> HttpRequest {
    let secs = ROLE_SESSION_SECS.to_string();
    let mut params = vec![
        ("Action", "AssumeRole"),
        ("RoleArn", role_arn),
        ("RoleSessionName", session_name),
        ("DurationSeconds", &secs),
    ];
    params.extend(external_id.map(|id| ("ExternalId", id)));
    sts_request(region, &params)
}

/// The STS `GetCallerIdentity` request, not signed. It needs no permission,
/// so it checks each valid key.
#[must_use]
pub fn caller_identity_request(region: &str) -> HttpRequest {
    sts_request(region, &[("Action", "GetCallerIdentity")])
}

/// The keys of an `AssumeRole` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleKeys {
    /// The access key id.
    pub access_key_id: String,
    /// The secret access key.
    pub secret_access_key: Secret,
    /// The session token.
    pub session_token: Secret,
    /// The expiry instant.
    pub expires_at: DateTime<Utc>,
}

/// Reads an `AssumeRole` reply. `None` when a value is not there.
#[must_use]
pub fn role_keys(body: &[u8]) -> Option<RoleKeys> {
    let body = std::str::from_utf8(body).ok()?;
    Some(RoleKeys {
        access_key_id: xml_text(body, "AccessKeyId")?,
        secret_access_key: Secret::new(xml_text(body, "SecretAccessKey")?),
        session_token: Secret::new(xml_text(body, "SessionToken")?),
        expires_at: DateTime::parse_from_rfc3339(&xml_text(body, "Expiration")?)
            .ok()?
            .with_timezone(&Utc),
    })
}

/// The `Code` and the `Message` of an AWS error reply in XML.
#[must_use]
pub fn error_reply(body: &[u8]) -> Option<(String, String)> {
    let body = std::str::from_utf8(body).ok()?;
    Some((xml_text(body, "Code")?, xml_text(body, "Message")?))
}

/// The text of the first element `tag`. The STS replies have no attributes
/// on these elements, and each name is there one time.
fn xml_text(body: &str, tag: &str) -> Option<String> {
    let (_, rest) = body.split_once(&format!("<{tag}>"))?;
    let (text, _) = rest.split_once(&format!("</{tag}>"))?;
    let text = text
        .trim()
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;
    use serde_json::json;

    /// The example secret key of the AWS docs.
    fn docs_signer(id: &str, file: &str, service: &str) -> Signer {
        Signer {
            access_key_id: id.to_owned(),
            secret_access_key: Secret::new(crate::test_data::text(file)),
            session_token: None,
            region: "us-east-1".to_owned(),
            service: service.to_owned(),
        }
    }

    fn signature(auth: &str) -> &str {
        auth.rsplit_once("Signature=").unwrap().1
    }

    #[test]
    fn a_read_action_has_a_read_word_and_gives_no_credentials() {
        for read in ["GetUser", "ListUsers", "DescribeInstances"] {
            assert!(is_read_action(read), "{read}");
        }
        for other in [
            "",
            "Get",
            "Getaway",
            "getUser",
            " GetUser",
            "DeleteUser",
            "ReceiveMessage",
            "GetSessionToken",
            "GetFederationToken",
            "GetClusterCredentialsWithIAM",
        ] {
            assert!(!is_read_action(other), "{other}");
        }
    }

    #[test]
    fn matches_the_iam_example_of_the_aws_docs() {
        // The example signs no payload header, so it calls the inner step.
        let s = docs_signer("AKIDEXAMPLE", "test-only-aws-docs-iam-key.txt", "iam");
        let now = Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap();
        let url =
            Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").unwrap();
        let headers = [
            (
                "content-type".to_owned(),
                "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
            ),
            ("x-amz-date".to_owned(), "20150830T123600Z".to_owned()),
        ];
        let empty = hex::encode(Sha256::digest(b""));
        let auth = s.authorization("GET", &url, &headers, &empty, now).unwrap();
        assert_eq!(
            signature(&auth),
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn matches_the_s3_examples_of_the_aws_docs() {
        let s = docs_signer(
            "AKIAIOSFODNN7EXAMPLE",
            "test-only-aws-docs-s3-key.txt",
            "s3",
        );
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let sign = |req: HttpRequest| {
            let r = s.sign(req, now).unwrap();
            signature(r.header_value("authorization").unwrap()).to_owned()
        };
        let host = "https://examplebucket.s3.amazonaws.com";
        assert_eq!(
            sign(HttpRequest::new("GET", format!("{host}/test.txt")).header("range", "bytes=0-9")),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            sign(HttpRequest::new("GET", format!("{host}/?lifecycle"))),
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );
        assert_eq!(
            sign(HttpRequest::new(
                "GET",
                format!("{host}/?prefix=J&max-keys=2")
            )),
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );
    }

    #[test]
    fn the_caller_cannot_set_the_signer_headers() {
        let mut s = docs_signer("AKIDEXAMPLE", "test-only-aws-docs-iam-key.txt", "sqs");
        s.session_token = Some("st".into());
        let mut req = HttpRequest::new("GET", "https://sqs.us-east-1.amazonaws.com/?b=x+y&a=%2B#f");
        for h in SIGNER_HEADERS {
            req = req.header(h, "evil");
        }
        let r = s.sign(req, Utc::now()).unwrap();
        for h in SIGNER_HEADERS {
            let values: Vec<_> = r.headers.iter().filter(|(k, _)| k == h).collect();
            assert_eq!(values.len(), 1, "{h}");
            assert_ne!(values[0].1, "evil", "{h}");
        }
        assert_eq!(r.header_value("x-amz-security-token"), Some("st"));
        assert_eq!(r.url, "https://sqs.us-east-1.amazonaws.com/?a=%2B&b=x%20y");
        let auth = r.header_value("authorization").unwrap();
        assert!(
            auth.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
            )
        );
    }

    #[test]
    fn canonical_paths() {
        let s3 = docs_signer("A", "test-only-aws-docs-iam-key.txt", "s3");
        let other = docs_signer("A", "test-only-aws-docs-iam-key.txt", "lambda");
        assert_eq!(s3.canonical_path("/b/a%20b//c+d"), "/b/a%20b//c%2Bd");
        assert_eq!(other.canonical_path("/b/a%20b//c:d/"), "/b/a%2520b/c%3Ad/");
        assert_eq!(other.canonical_path("/"), "/");
        assert_eq!(s3.canonical_path("/"), "/");
    }

    #[test]
    fn role_arns() {
        for ok in [
            "arn:aws:iam::123456789012:role/San",
            "arn:aws-cn:iam::123456789012:role/path/to/San_Mateo-1",
        ] {
            assert!(is_role_arn(ok), "{ok}");
        }
        for bad in [
            "",
            "arn:aws:iam::123456789012:user/San",
            "arn:aws:iam::12345:role/San",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam::123456789012:role/a b",
            "arn:evil:iam::123456789012:role/San",
            "arn:aws:sts::123456789012:role/San",
        ] {
            assert!(!is_role_arn(bad), "{bad}");
        }
        assert_eq!(sts_region("arn:aws-cn:iam::1:role/x"), "cn-north-1");
        assert_eq!(sts_region("us-gov-east-1"), "us-gov-west-1");
        assert_eq!(sts_region("eu-west-1"), "us-east-1");
        assert_eq!(role_session_name("a b/ü"), "san-mateo-a-b--");
        assert_eq!(role_session_name(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn sts_messages() {
        let r = assume_role_request("cn-north-1", "arn", "name", Some("e/1"));
        assert_eq!(r.url, "https://sts.cn-north-1.amazonaws.com.cn/");
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("ExternalId=e%2F1"), "{body}");
        let r = assume_role_request("us-east-1", "arn", "name", None);
        assert!(!String::from_utf8(r.body).unwrap().contains("ExternalId"));
        assert_eq!(role_keys(b"<Credentials/>"), None);
        assert_eq!(
            error_reply(b"<Error><Code>AccessDenied</Code><Message>a &amp; b</Message></Error>"),
            Some(("AccessDenied".to_owned(), "a & b".to_owned()))
        );
    }

    #[test]
    fn signers_need_a_plain_region_and_service() {
        let p = Provider {
            auth_mode: AuthMode::AwsSigV4,
            ..Provider::default()
        };
        let vars = |cfg: Value| {
            json!({"connectionConfig": cfg,
                   "credentials": {"access_key_id": "A", "secret_access_key": "S"}})
        };
        let ok = signer(
            &p,
            &vars(json!({"region": "eu-west-1", "service": "bedrock-runtime", "signing_name": "bedrock"})),
        )
        .unwrap()
        .unwrap();
        assert_eq!((&*ok.region, &*ok.service), ("eu-west-1", "bedrock"));
        assert!(signer(&p, &vars(json!({"region": "eu/x", "service": "s3"}))).is_err());
        assert!(signer(&p, &vars(json!({"service": "s3"}))).is_err());
        assert_eq!(
            signer(&Provider::default(), &vars(json!({}))).unwrap(),
            None
        );
    }

    #[test]
    fn reads_the_nango_header_form() {
        let s = from_header_template(
            "${awsSigV4(${credentials.username}, ${credentials.password}, us-east-1, iam)}",
        )
        .unwrap();
        assert_eq!(s.access_key_id.as_deref(), Some("${credentials.username}"));
        assert_eq!(s.region.as_deref(), Some("us-east-1"));
        assert_eq!(s.service.as_deref(), Some("iam"));
        assert_eq!(from_header_template("Bearer ${apiKey}"), None);
        assert_eq!(from_header_template("${awsSigV4(a, b)}"), None);
    }
}
