//! The fields of the connect page follow the field rules of the catalog
//! (issue #225).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::Request;
use common::{Harness, harness_with_catalog};
use san_mateo::credentials::Credentials;
use san_mateo::model::IntegrationDefaults;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectOptions, ConnectSessionInput, Connection, ConnectionKey, Error, GetOptions,
    NewIntegration, Registry, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r#"
key_as_user:
    display_name: Key As User
    auth_mode: BASIC
    credentials:
        username: {type: string, title: Secret Key, secret: true}
        password: {type: string, title: '', default_value: '', hidden: true}
    proxy: {base_url: https://api.example.com}
filled_password:
    display_name: Filled Password
    auth_mode: BASIC
    credentials:
        username: {type: string, title: API Key}
        password: {type: string, title: '', default_value: X, hidden: true}
    proxy: {base_url: https://api.example.com}
key_as_password:
    display_name: Key As Password
    auth_mode: BASIC
    credentials:
        username: {type: string, title: '', default_value: '', hidden: true}
        password: {type: string, title: API Key, secret: true}
    proxy: {base_url: https://api.example.com}
plain:
    display_name: Plain
    auth_mode: BASIC
    proxy: {base_url: https://api.example.com}
keyed:
    display_name: Keyed
    auth_mode: API_KEY
    credentials:
        apiKey: {type: string, title: '<b>Token</b>'}
    connection_config:
        version: {type: string, title: '', hidden: true, default_value: v1}
        region: {type: string, title: Region, default_value: us}
        note: {type: string, title: Note, optional: true}
        site: {type: string, title: '', hidden: true}
        app_secret: {type: string, title: App secret, secret: true}
    proxy: {base_url: https://api.example.com}
machine:
    display_name: Machine
    auth_mode: OAUTH2_CC
    token_url: https://auth.example.com/token
    credentials:
        client_id: {type: string, title: Account, secret: true}
        client_secret: {type: string, title: '', hidden: true, default_value: none}
    proxy: {base_url: https://api.example.com}
twostep:
    display_name: Two Step
    auth_mode: TWO_STEP
    token_url: https://auth.example.com/token
    token_params:
        user: ${credentials.userName}
        client: ${credentials.client}
    token_response: {token: token}
    credentials:
        userName: {type: string, title: ''}
        otp: {type: string, title: Code, optional: true}
        client: {type: string, title: '', hidden: true, default_value: public}
    proxy: {base_url: https://api.example.com}
shop:
    display_name: Shop
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.shop}.example.com/authorize
    token_url: https://${connectionConfig.shop}.example.com/token
    connection_config:
        shop: {type: string, title: Shop, pattern: '^[a-z]+$'}
        kind: {type: string, title: '', hidden: true, default_value: seller}
    proxy: {base_url: https://api.example.com}
login_host:
    display_name: Login Host
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.host}/authorize || https://login.example.com/authorize
    token_url: https://${connectionConfig.host}/token || https://login.example.com/token
    connection_config:
        host: {type: string, title: Host, optional: true}
    proxy: {base_url: https://api.example.com}
default_host:
    display_name: Default Host
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.host}/authorize
    token_url: https://${connectionConfig.host}/token
    connection_config:
        host: {type: string, title: Host, default_value: login.example.com}
    proxy: {base_url: https://api.example.com}
guided:
    display_name: Guided
    auth_mode: API_KEY
    credentials:
        apiKey: {type: string, title: API Key, description: 'Settings > <i>Keys</i>.'}
    connection_config:
        a_site: {type: string, title: Site, prefix: 'https://', suffix: .example.com}
        b_region: {type: string, title: Region, enum: [us, 'e"u'], description: Your region}
        c_plan: {type: string, title: Plan, enum: [free, pro], default_value: pro}
        d_kind: {type: string, title: Kind, enum: [x, y], optional: true, description: Kind}
    proxy: {base_url: https://api.example.com}
"#;

async fn ready() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in [
        "key_as_user",
        "filled_password",
        "key_as_password",
        "plain",
        "keyed",
        "machine",
        "twostep",
        "shop",
        "login_host",
        "default_host",
        "guided",
    ] {
        let oauth = ["shop", "login_host", "default_host"].contains(&key);
        let new = NewIntegration {
            unique_key: key.to_owned(),
            provider: key.to_owned(),
            client_id: oauth.then(|| "client".to_owned()),
            client_secret: oauth.then(|| Secret::new(common::random_secret())),
            ..NewIntegration::default()
        };
        h.san.create_integration("dev", new).await.unwrap();
    }
    h
}

async fn session(h: &Harness, key: &str, config: Value) -> String {
    let Value::Object(connection_config) = config else {
        panic!("the config defaults must be an object")
    };
    let defaults = IntegrationDefaults {
        connection_config,
        ..IntegrationDefaults::default()
    };
    let input = ConnectSessionInput {
        allowed_integrations: vec![key.to_owned()],
        integrations_config_defaults: BTreeMap::from([(key.to_owned(), defaults)]),
        ..ConnectSessionInput::default()
    };
    let created = h.san.create_connect_session("dev", input).await.unwrap();
    created.token.expose().to_owned()
}

/// The connect page for one integration.
async fn page(h: &Harness, key: &str, config: Value) -> String {
    let token = session(h, key, config).await;
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(
            Request::get(format!("/connect?session_token={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// The visible fields of a page: label, name, type, and `true` when the
/// browser requires a value.
fn fields(html: &str) -> Vec<(&str, &str, &str, bool)> {
    fn attr<'a>(tag: &'a str, name: &str) -> &'a str {
        let from = tag.split_once(&format!(" {name}=\"")).unwrap().1;
        from.split_once('"').unwrap().0
    }
    html.split("<label>")
        .skip(1)
        .map(|part| {
            let (label, rest) = part.split_once("<input").unwrap();
            let tag = rest.split_once('>').unwrap().0;
            let required = tag.split(' ').any(|a| a == "required");
            (label, attr(tag, "name"), attr(tag, "type"), required)
        })
        .collect()
}

async fn basic(h: &Harness, key: &str, user: &str, pass: &str) -> Result<Connection, Error> {
    let token = session(h, key, json!({})).await;
    h.san
        .connect_basic(
            &token,
            key,
            user.to_owned(),
            Secret::new(pass),
            ConnectOptions::default(),
        )
        .await
}

async fn credentials(h: &Harness, c: &Connection) -> Credentials {
    let key = ConnectionKey::new(&c.provider_config_key, &c.connection_id);
    h.san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap()
        .credentials
}

#[tokio::test]
async fn a_basic_form_asks_only_for_the_key() {
    let h = ready().await;
    for (key, want) in [
        ("key_as_user", ("Secret Key", "username", "password", true)),
        ("filled_password", ("API Key", "username", "text", true)),
        ("key_as_password", ("API Key", "password", "password", true)),
    ] {
        let html = page(&h, key, json!({})).await;
        assert_eq!(fields(&html), [want], "{key}");
    }
}

#[tokio::test]
async fn a_provider_with_no_schema_keeps_its_fields() {
    let h = ready().await;
    let html = page(&h, "plain", json!({})).await;
    assert_eq!(
        fields(&html),
        [
            ("User name", "username", "text", true),
            ("Password", "password", "password", true),
        ]
    );
}

#[tokio::test]
async fn a_form_follows_the_field_rules_of_the_catalog() {
    let h = ready().await;
    let html = page(&h, "keyed", json!({})).await;
    assert_eq!(
        fields(&html),
        [
            ("&lt;b&gt;Token&lt;/b&gt;", "apiKey", "password", true),
            ("App secret", "params[app_secret]", "password", true),
            ("Note", "params[note]", "text", false),
            // A default fills an empty value.
            ("Region", "params[region]", "text", false),
            // Hidden, but nothing fills it: only the person can.
            ("site", "params[site]", "text", true),
        ]
    );
    let html = page(&h, "machine", json!({})).await;
    assert_eq!(fields(&html), [("Account", "client_id", "password", true)]);
    let html = page(&h, "twostep", json!({})).await;
    assert_eq!(
        fields(&html),
        [
            ("Code", "otp", "text", false),
            ("userName", "userName", "text", true),
        ]
    );
}

#[tokio::test]
async fn a_form_does_not_ask_for_a_value_of_the_session() {
    let h = ready().await;
    let html = page(&h, "keyed", json!({"site": "a", "app_secret": "b"})).await;
    let names: Vec<&str> = fields(&html).iter().map(|f| f.1).collect();
    assert_eq!(names, ["apiKey", "params[note]", "params[region]"]);

    // An OAuth2 form with a field for the person, then with none: a link.
    let html = page(&h, "shop", json!({})).await;
    assert_eq!(fields(&html), [("Shop", "params[shop]", "text", true)]);
    let html = page(&h, "shop", json!({"shop": "acme"})).await;
    assert!(fields(&html).is_empty(), "{html}");
    assert!(
        html.contains("<a class=\"button\"") && !html.contains("<form"),
        "{html}"
    );
}

#[tokio::test]
async fn an_empty_basic_field_gets_its_catalog_default() {
    let h = ready().await;
    for (key, typed, want) in [
        ("key_as_user", ("k", ""), ("k", "")),
        ("filled_password", ("k", ""), ("k", "X")),
        ("filled_password", ("k", "own"), ("k", "own")),
        ("key_as_password", ("", "k"), ("", "k")),
    ] {
        let c = basic(&h, key, typed.0, typed.1).await.unwrap();
        let Credentials::Basic { username, password } = credentials(&h, &c).await else {
            panic!("{key}: not BASIC credentials")
        };
        assert!(
            username == want.0 && password.expose() == want.1,
            "{key}: wrong credentials"
        );
    }
    for key in ["plain", "key_as_user"] {
        assert!(
            matches!(basic(&h, key, "", "p").await, Err(Error::MissingField(f)) if f == "username"),
            "{key}"
        );
    }
}

#[tokio::test]
async fn the_token_modes_send_the_catalog_default() {
    let h = ready().await;
    let url = "https://auth.example.com/token";
    let reply = json!({"token": "t", "access_token": "t", "token_type": "bearer"});
    h.http
        .reply("POST", url, HttpResponse::new(200, reply.to_string()));

    let token = session(&h, "twostep", json!({})).await;
    let mut typed = Map::new();
    typed.insert("userName".to_owned(), json!("ada"));
    typed.insert("client".to_owned(), json!(""));
    let c = h
        .san
        .connect_two_step(&token, "twostep", typed, ConnectOptions::default())
        .await
        .unwrap();
    // The stored fields make the next token, so they hold the default too.
    let Credentials::TwoStep(stored) = credentials(&h, &c).await else {
        panic!("not TWO_STEP credentials")
    };
    let client = stored.fields.get("client").and_then(Value::as_str);
    assert!(client.is_some_and(|c| c == "public"), "no default");

    let token = session(&h, "machine", json!({})).await;
    let c = h
        .san
        .connect_client_credentials(
            &token,
            "machine",
            "acct".to_owned(),
            Secret::new(""),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    let Credentials::OAuth2ClientCredentials(stored) = credentials(&h, &c).await else {
        panic!("not OAUTH2_CC credentials")
    };
    assert_eq!(stored.client_secret, Secret::new("none"));
}

#[tokio::test]
async fn a_form_shows_the_help_the_choices_and_the_fixed_text() {
    let h = ready().await;
    let html = page(&h, "guided", json!({})).await;
    // The help is markup-safe, and the input names it before the result.
    for want in [
        "<input name=\"apiKey\" type=\"password\" required \
         aria-describedby=\"hint-guided-apiKey result-guided\"></label>\
         <p class=\"hint\" id=\"hint-guided-apiKey\">Settings &gt; &lt;i&gt;Keys&lt;/i&gt;.</p>",
        "<label>Site<span class=\"row\"><span>https://</span>\
         <input name=\"params[a_site]\" type=\"text\" required aria-describedby=\"result-guided\">\
         <span>.example.com</span></span></label>",
        // A required choice starts empty, so the person must choose.
        "<select name=\"params[b_region]\" required \
         aria-describedby=\"hint-guided-params[b_region] result-guided\">\
         <option value=\"\">Choose a value</option>\
         <option>us</option><option>e&quot;u</option></select>",
        // A default is the first choice of the person.
        "<select name=\"params[c_plan]\" aria-describedby=\"result-guided\">\
         <option>free</option><option selected>pro</option></select>",
        // An optional choice can stay empty. Help that repeats the label is
        // not shown.
        "<select name=\"params[d_kind]\" aria-describedby=\"result-guided\">\
         <option value=\"\">No value</option><option>x</option><option>y</option></select>",
    ] {
        assert!(html.contains(want), "no {want} in {html}");
    }
}

/// Submits the connect form of an `OAUTH2` provider as a browser does: an
/// empty field is in the query. Gives the status and the redirect.
async fn submit(h: &Harness, key: &str, query: &str) -> (u16, String) {
    let token = session(h, key, json!({})).await;
    let uri = format!("/oauth/connect/{key}?connect_session_token={token}{query}");
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let to = res.headers().get("location");
    let to = to.map_or("", |v| v.to_str().unwrap()).to_owned();
    (res.status().as_u16(), to)
}

/// Issue #244: an empty field that sets a URL host is a field with no value.
#[tokio::test]
async fn an_empty_host_field_connects_as_a_field_not_sent() {
    let h = ready().await;
    for key in ["login_host", "default_host"] {
        for query in ["", "&params%5Bhost%5D="] {
            let (status, to) = submit(&h, key, query).await;
            assert_eq!(status, 302, "{key} {query:?}");
            assert!(
                to.starts_with("https://login.example.com/authorize?"),
                "{key} {query:?}: wrong host"
            );
        }
        // The host rule still applies to each value that the person types.
        for typed in ["attacker.example.org", "%20", "login.example.com.evil.org"] {
            let (status, _) = submit(&h, key, &format!("&params%5Bhost%5D={typed}")).await;
            assert_eq!(status, 400, "{key} {typed}");
        }
    }
    // A required field still needs a value.
    let (status, _) = submit(&h, "shop", "&params%5Bshop%5D=").await;
    assert_eq!(status, 400);
}

/// Issue #244, with the built-in catalog: "Leave it empty to use
/// login.salesforce.com."
#[tokio::test]
async fn an_empty_salesforce_login_host_uses_the_normal_host() {
    let h = harness_with_catalog(Registry::new(), include_str!("../providers/providers.yaml"));
    let new = NewIntegration {
        unique_key: "salesforce".to_owned(),
        provider: "salesforce".to_owned(),
        client_id: Some("client".to_owned()),
        client_secret: Some(Secret::new(common::random_secret())),
        ..NewIntegration::default()
    };
    h.san.create_integration("dev", new).await.unwrap();
    let (status, to) = submit(&h, "salesforce", "&params%5Bhostname%5D=").await;
    assert_eq!(status, 302);
    assert!(to.starts_with("https://login.salesforce.com/services/oauth2/authorize?"));
}
