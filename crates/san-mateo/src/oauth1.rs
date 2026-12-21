//! `OAuth` 1.0a request signing (RFC 5849): the signature base string,
//! `HMAC-SHA1` and `PLAINTEXT` signatures, and the `Authorization` header.
//! Pure functions: the service sends the requests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use sha1::Sha1;
use url::Url;

use crate::error::{Error, Result};
use crate::provider::OAuth1SignatureMethod;
use crate::transport::HttpRequest;

/// RFC 5849 3.6: encode all bytes except the unreserved characters.
const RESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Encodes `s` as RFC 5849 3.6 tells.
#[must_use]
pub fn encode(s: &str) -> String {
    utf8_percent_encode(s, RESERVED).to_string()
}

/// The keys and values that sign one request.
#[derive(Clone)]
pub struct Signer<'a> {
    /// The consumer key (the client id of the integration).
    pub consumer_key: &'a str,
    /// The consumer secret (the client secret of the integration).
    pub consumer_secret: &'a str,
    /// The token: temporary or access. `None` for the request token call.
    pub token: Option<&'a str>,
    /// The token secret. Empty for the request token call.
    pub token_secret: &'a str,
    /// The signature method.
    pub method: OAuth1SignatureMethod,
    /// Unix seconds.
    pub timestamp: i64,
    /// A random value, new for each request.
    pub nonce: &'a str,
    /// Extra `oauth_` parameters, for example `oauth_callback` or
    /// `oauth_verifier`.
    pub extra: Vec<(String, String)>,
}

impl std::fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer").finish_non_exhaustive()
    }
}

impl Signer<'_> {
    const fn method_name(&self) -> &'static str {
        match self.method {
            OAuth1SignatureMethod::HmacSha1 => "HMAC-SHA1",
            OAuth1SignatureMethod::Plaintext => "PLAINTEXT",
        }
    }

    /// The `oauth_` parameters without the signature.
    fn protocol_params(&self) -> Vec<(String, String)> {
        let mut p = vec![
            (
                "oauth_consumer_key".to_owned(),
                self.consumer_key.to_owned(),
            ),
            ("oauth_nonce".to_owned(), self.nonce.to_owned()),
            (
                "oauth_signature_method".to_owned(),
                self.method_name().to_owned(),
            ),
            ("oauth_timestamp".to_owned(), self.timestamp.to_string()),
            ("oauth_version".to_owned(), "1.0".to_owned()),
        ];
        if let Some(t) = self.token {
            p.push(("oauth_token".to_owned(), t.to_owned()));
        }
        p.extend(self.extra.iter().cloned());
        p
    }

    /// Returns the signature of a request. `form` is the decoded body when
    /// the body is `application/x-www-form-urlencoded`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a URL that does not parse.
    pub fn signature(&self, method: &str, url: &str, form: &[(String, String)]) -> Result<String> {
        let key = format!(
            "{}&{}",
            encode(self.consumer_secret),
            encode(self.token_secret)
        );
        Ok(match self.method {
            OAuth1SignatureMethod::Plaintext => key,
            OAuth1SignatureMethod::HmacSha1 => {
                let base = base_string(method, url, form, &self.protocol_params())?;
                // HMAC accepts a key of any length.
                let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key.as_bytes())
                    .unwrap_or_else(|_| unreachable!());
                mac.update(base.as_bytes());
                STANDARD.encode(mac.finalize().into_bytes())
            }
        })
    }

    /// Returns the `Authorization` header value of a request.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a URL that does not parse.
    pub fn authorization(
        &self,
        method: &str,
        url: &str,
        form: &[(String, String)],
    ) -> Result<String> {
        let sig = self.signature(method, url, form)?;
        let mut params = self.protocol_params();
        params.push(("oauth_signature".to_owned(), sig));
        let parts: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}=\"{}\"", encode(k), encode(v)))
            .collect();
        Ok(format!("OAuth {}", parts.join(", ")))
    }

    /// Adds the `Authorization` header to `req`. A form body is part of the
    /// signature.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a URL that does not parse.
    pub fn sign(&self, req: HttpRequest) -> Result<HttpRequest> {
        let form: Vec<(String, String)> = if req
            .header_value("content-type")
            .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"))
        {
            url::form_urlencoded::parse(&req.body)
                .into_owned()
                .collect()
        } else {
            Vec::new()
        };
        let auth = self.authorization(&req.method, &req.url, &form)?;
        Ok(req.header("authorization", auth))
    }
}

/// Returns the RFC 5849 3.4.1 signature base string.
///
/// # Errors
///
/// [`Error::Invalid`] for a URL that does not parse.
pub fn base_string(
    method: &str,
    url: &str,
    form: &[(String, String)],
    oauth: &[(String, String)],
) -> Result<String> {
    let u =
        Url::parse(url).map_err(|_| Error::Invalid("the OAuth1 URL is not valid".to_owned()))?;
    let host = u
        .host_str()
        .ok_or_else(|| Error::Invalid("the OAuth1 URL has no host".to_owned()))?
        .to_ascii_lowercase();
    // `Url` drops a default port.
    let port = u.port().map_or_else(String::new, |p| format!(":{p}"));
    let base_uri = format!("{}://{host}{port}{}", u.scheme(), u.path());
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .into_owned()
        .chain(form.iter().cloned())
        .chain(
            oauth
                .iter()
                .filter(|(k, _)| k != "oauth_signature")
                .cloned(),
        )
        .map(|(k, v)| (encode(&k), encode(&v)))
        .collect();
    pairs.sort();
    let normalized: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Ok(format!(
        "{}&{}&{}",
        method.to_ascii_uppercase(),
        encode(&base_uri),
        encode(&normalized.join("&"))
    ))
}

/// Reads a form reply (`oauth_token=..&oauth_token_secret=..`).
#[must_use]
pub fn parse_reply(body: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    url::form_urlencoded::parse(body)
        .into_owned()
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn rfc_5849_base_string() {
        // RFC 5849 3.4.1.1.
        let got = base_string(
            "post",
            "http://EXAMPLE.COM:80/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b",
            &url::form_urlencoded::parse(b"c2&a3=2+q")
                .into_owned()
                .collect::<Vec<_>>(),
            &pairs(&[
                ("oauth_consumer_key", "9djdj82h48djs9d2"),
                ("oauth_token", "kkk9d7dh3k39sjv7"),
                ("oauth_signature_method", "HMAC-SHA1"),
                ("oauth_timestamp", "137131201"),
                ("oauth_nonce", "7d8f3e4a"),
                ("oauth_signature", "ignored"),
            ]),
        )
        .unwrap();
        assert_eq!(
            got,
            "POST&http%3A%2F%2Fexample.com%2Frequest&a2%3Dr%2520b%26a3%3D2%2520q\
             %26a3%3Da%26b5%3D%253D%25253D%26c%2540%3D%26c2%3D%26oauth_consumer_\
             key%3D9djdj82h48djs9d2%26oauth_nonce%3D7d8f3e4a%26oauth_signature_m\
             ethod%3DHMAC-SHA1%26oauth_timestamp%3D137131201%26oauth_token%3Dkkk\
             9d7dh3k39sjv7"
        );
        assert!(base_string("GET", "not a url", &[], &[]).is_err());
        // A port that is not the default stays.
        assert!(
            base_string("GET", "https://a.example:8443/x", &[], &[])
                .unwrap()
                .starts_with("GET&https%3A%2F%2Fa.example%3A8443%2Fx&")
        );
    }

    fn twitter() -> Signer<'static> {
        Signer {
            consumer_key: "xvz1evFS4wEEPTGEFPHBog",
            consumer_secret: "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3WpwPAoE3Z7kBw",
            token: Some("370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb"),
            token_secret: "LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE",
            method: OAuth1SignatureMethod::HmacSha1,
            timestamp: 1_318_622_958,
            nonce: "kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg",
            extra: Vec::new(),
        }
    }

    #[test]
    fn hmac_sha1_matches_the_published_example() {
        // The widely published "Creating a signature" example.
        let req = HttpRequest::new(
            "POST",
            "https://api.twitter.com/1.1/statuses/update.json?include_entities=true",
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            b"status=Hello%20Ladies%20%2b%20Gentlemen%2c%20a%20signed%20OAuth%20request%21"
                .to_vec(),
        );
        let signed = twitter().sign(req).unwrap();
        let auth = signed.header_value("authorization").unwrap();
        assert!(auth.starts_with("OAuth oauth_consumer_key=\"xvz1evFS4wEEPTGEFPHBog\", "));
        assert!(
            auth.ends_with("oauth_signature=\"hCtSmYh%2BiHYCEqBWrE7C7hYmtUk%3D\""),
            "{auth}"
        );
        // A JSON body is not part of the signature.
        let json = HttpRequest::new("POST", "https://a.example/x")
            .header("content-type", "application/json")
            .body(b"{\"a\":1}".to_vec());
        let plain = HttpRequest::new("POST", "https://a.example/x");
        assert_eq!(
            twitter().sign(json).unwrap().header_value("authorization"),
            twitter().sign(plain).unwrap().header_value("authorization")
        );
    }

    #[test]
    fn plaintext_and_extra_params() {
        let s = Signer {
            method: OAuth1SignatureMethod::Plaintext,
            token: None,
            token_secret: "",
            consumer_secret: "a&b",
            extra: pairs(&[("oauth_callback", "https://cb.example/x?y=1")]),
            ..twitter()
        };
        assert_eq!(
            s.signature("GET", "https://a.example", &[]).unwrap(),
            "a%26b&"
        );
        let auth = s.authorization("GET", "https://a.example", &[]).unwrap();
        assert!(auth.contains("oauth_callback=\"https%3A%2F%2Fcb.example%2Fx%3Fy%3D1\""));
        assert!(auth.contains("oauth_signature=\"a%2526b%26\""));
        assert!(!auth.contains("oauth_token="));
        assert_eq!(format!("{s:?}"), "Signer { .. }");
    }

    #[test]
    fn form_replies() {
        let r = parse_reply(b"oauth_token=t&oauth_token_secret=s%2B&oauth_callback_confirmed=true");
        assert_eq!(r["oauth_token"], "t");
        assert_eq!(r["oauth_token_secret"], "s+");
        assert_eq!(encode("a b~*"), "a%20b~%2A");
    }
}
