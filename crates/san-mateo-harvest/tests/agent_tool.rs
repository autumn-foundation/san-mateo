//! The grant tool of the `agent` feature, on a real San Mateo and the
//! Postgres agent runtime (ADR 0020). SQLite stays out of this workspace
//! (ADR 0007), so the durable test needs `SAN_MATEO_TEST_DATABASE_URL`.
//!
//! - An end user with no connection gets a connect wait with the grant
//!   connect link. After the user connects, the app answers the wait from
//!   the list of waits, and the same call reads the provider.
//! - A connected user reads at once, a read tool sends no write, and a run
//!   for nobody or for a user with no grant gets a plain error.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::LazyLock;

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use autumn_harvest_agent::message::RunId;
use autumn_harvest_agent::{
    AgentError, AgentHarness, AgentModel, AgentReport, AgentTask, BoxFuture, ChatRequest,
    ChatResponse, ContentPart, EndUserId, ErrorKind, Principal, StopReason, TokenUsage, Tool,
    ToolContext, ToolEffect,
};
use common::{CATALOG, ENV, SECRET, SERVER, start};
use san_mateo::caller::{GrantCaller, ProviderCaller, RemoteClient};
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::store::GrantIntegration;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, GrantSpec, ImportConnection, KeyRing,
    MemoryStore, MemoryTransport, NewIntegration, SanMateo, Secret,
};
use san_mateo_harvest::agent::{GrantSource, GrantTool, READ_TOOL, answer_connected, waits_for};
use serde_json::{Map, Value, json};

const CONNECT_PAGE: &str = "https://app.example.com/connect";
const ITEMS: &str = "https://api.keyed.example.com/v1/items";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A San Mateo with the `keyed` integration and a grant connect page.
async fn service() -> (SanMateo, MemoryTransport) {
    service_with(Some(CONNECT_PAGE)).await
}

/// A San Mateo with the `keyed` integration and the grant connect page
/// `page`.
async fn service_with(page: Option<&str>) -> (SanMateo, MemoryTransport) {
    let http = MemoryTransport::new();
    let mut env = EnvironmentConfig::new(ENV, SECRET);
    env.grant_connect_url = page.map(str::to_owned);
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(env)
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(http.clone()))
        .clock(Arc::new(ManualClock::new(start())))
        .entropy(Arc::new(SeqEntropy::default()))
        .build()
        .unwrap();
    san.create_integration(
        ENV,
        NewIntegration {
            unique_key: "keyed".to_owned(),
            provider: "keyed".to_owned(),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    (san, http)
}

/// A read grant on `keyed` for `user`.
async fn grant(san: &SanMateo, user: &str) -> Secret {
    san.create_grant(
        ENV,
        GrantSpec {
            display_name: "agent".to_owned(),
            end_user_id: user.to_owned(),
            integrations: vec![GrantIntegration::new("keyed", false)],
            expires_in_ms: DAY_MS,
            max_uses: None,
            require_purpose: false,
            approval: san_mateo::store::ApprovalMode::None,
            require_dpop: false,
            dpop_jkt: None,
        },
    )
    .await
    .unwrap()
    .token
}

/// The user connects `keyed`.
async fn connect(san: &SanMateo, user: &str) {
    san.import_connection(
        ENV,
        ImportConnection {
            connection_id: Some(format!("k-{user}")),
            provider_config_key: "keyed".to_owned(),
            credentials: Credentials::ApiKey {
                api_key: Secret::new("api-key-1"),
            },
            connection_config: Map::new(),
            metadata: Map::new(),
            tags: BTreeMap::new(),
            end_user: Some(EndUser {
                id: user.to_owned(),
                email: None,
                display_name: None,
                tags: BTreeMap::new(),
                organization: None,
            }),
            webhook_url_override: None,
        },
    )
    .await
    .unwrap();
}

/// The grants that the app holds, by end user.
#[derive(Default)]
struct Grants {
    callers: Mutex<BTreeMap<String, Arc<dyn ProviderCaller>>>,
}

impl Grants {
    fn hold(&self, user: &str, caller: Arc<dyn ProviderCaller>) {
        self.callers.lock().unwrap().insert(user.to_owned(), caller);
    }
}

impl GrantSource for Grants {
    fn caller<'a>(
        &'a self,
        end_user: &'a EndUserId,
    ) -> BoxFuture<'a, Result<Option<Arc<dyn ProviderCaller>>, AgentError>> {
        let caller = self.callers.lock().unwrap().get(end_user.as_str()).cloned();
        Box::pin(async move { Ok(caller) })
    }
}

/// A model that plays a fixed list of turns.
#[derive(Debug)]
struct Script(Mutex<VecDeque<ChatResponse>>);

impl AgentModel for Script {
    fn chat<'a>(
        &'a self,
        _request: &'a ChatRequest,
    ) -> BoxFuture<'a, Result<ChatResponse, AgentError>> {
        let next = self.0.lock().unwrap().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| AgentError::new(ErrorKind::Provider, "the script ran out"))
        })
    }
}

fn script() -> Arc<Script> {
    let call = ChatResponse {
        content: vec![ContentPart::ToolCall {
            id: "c1".to_owned(),
            name: READ_TOOL.to_owned(),
            arguments: json!({"integration": "keyed", "endpoint": "/v1/items"}),
        }],
        stop_reason: StopReason::ToolUse,
        usage: TokenUsage::new(1, 0),
    };
    let done = ChatResponse {
        content: vec![ContentPart::Text("two items".to_owned())],
        stop_reason: StopReason::EndTurn,
        usage: TokenUsage::new(1, 0),
    };
    Arc::new(Script(Mutex::new(VecDeque::from([call, done]))))
}

fn tool_results(report: &AgentReport) -> Vec<String> {
    report
        .messages
        .iter()
        .flat_map(|message| message.content.iter())
        .filter_map(|part| match part {
            ContentPart::ToolResult { content, .. } => Some(content.clone()),
            _ => None,
        })
        .collect()
}

fn ctx(user: Option<&str>) -> ToolContext {
    let mut ctx = ToolContext::new(RunId::new("run-1"), "c1");
    ctx.principal = user.map(Principal::end_user);
    ctx
}

#[tokio::test]
async fn the_tool_answers_each_case_without_a_wait() {
    let (san, http) = service().await;
    http.reply("GET", ITEMS, HttpResponse::json(200, &json!([])));
    let grants = Arc::new(Grants::default());
    let token = grant(&san, "u-1").await;
    grants.hold("u-1", Arc::new(GrantCaller::new(san.clone(), token)));
    connect(&san, "u-1").await;
    let source: Arc<dyn GrantSource> = grants.clone();
    let read = GrantTool::read(source.clone()).integrations(["keyed"]);
    let write = GrantTool::write(source);
    assert_eq!(read.effect(), ToolEffect::ReadOnly);
    assert_eq!(write.effect(), ToolEffect::Write);
    assert_eq!(
        read.input_schema()["properties"]["integration"]["enum"],
        json!(["keyed"])
    );

    let input = json!({"integration": "keyed", "endpoint": "/v1/items"});
    let ok = read
        .execute(input.clone(), &ctx(Some("u-1")))
        .await
        .unwrap();
    assert_eq!(ok, json!({"status": 200, "body": []}));

    let nobody = read.execute(input.clone(), &ctx(None)).await.unwrap_err();
    assert_eq!(nobody.kind(), ErrorKind::Tool);
    assert!(nobody.to_string().contains("no end user"), "{nobody}");

    let stranger = read
        .execute(input.clone(), &ctx(Some("u-9")))
        .await
        .unwrap_err();
    assert!(stranger.to_string().contains("no grant"), "{stranger}");

    let post = json!({"integration": "keyed", "method": "POST", "endpoint": "/v1/items"});
    let refused = read.execute(post, &ctx(Some("u-1"))).await.unwrap_err();
    assert!(refused.to_string().contains("write tool"), "{refused}");

    let other = json!({"integration": "crm", "endpoint": "/v1/items"});
    let refused = read.execute(other, &ctx(Some("u-1"))).await.unwrap_err();
    assert!(refused.to_string().contains("cannot call"), "{refused}");

    let posted = json!({"integration": "keyed", "method": "POST", "endpoint": "/v1/items", "body": {"a": 1}});
    let read_only = write.execute(posted, &ctx(Some("u-1"))).await.unwrap_err();
    assert!(
        read_only.to_string().contains("grant_read_only"),
        "{read_only}"
    );
    assert_eq!(read_only.authorization(), None);
    assert_eq!(
        http.requests_to(ITEMS).len(),
        1,
        "only the allowed read went out"
    );
}

/// The endpoint is text of the model. With a hosted San Mateo, a `..` in it
/// went to another route with the grant token: `/grants/narrow` gave the
/// model a token, and another integration key went past the list of the tool.
#[tokio::test]
async fn an_endpoint_of_the_model_stays_in_the_integration_of_the_tool() {
    let remote = MemoryTransport::new();
    let client =
        RemoteClient::new(SERVER, Secret::new("smg_parent"), Arc::new(remote.clone())).unwrap();
    let grants = Arc::new(Grants::default());
    grants.hold("u-1", Arc::new(client));
    let source: Arc<dyn GrantSource> = grants.clone();
    let read = GrantTool::read(source.clone()).integrations(["keyed"]);
    let write = GrantTool::write(source).integrations(["keyed"]);
    for (tool, method, endpoint) in [
        (&write, "POST", "/../../../grants/narrow"),
        (&write, "POST", "/../../../grant/release"),
        (&write, "POST", "/../crm/v1/items"),
        (&read, "GET", "/../crm/v1/items"),
        (&read, "GET", "/%2e%2e/crm/v1/items"),
    ] {
        remote.reply(
            method,
            &format!("{SERVER}/grant/proxy/keyed{endpoint}"),
            HttpResponse::json(200, &json!({"data": {"token": "smg_child"}})),
        );
        let input = json!({"integration": "keyed", "method": method, "endpoint": endpoint});
        let got = tool.execute(input, &ctx(Some("u-1"))).await;
        assert!(got.is_err(), "{endpoint}: the model got a reply");
        assert!(remote.requests().is_empty(), "{endpoint}: was sent");
    }
}

#[tokio::test]
async fn the_tool_asks_for_and_logs_the_goal_and_the_intent() {
    let (san, http) = service().await;
    http.reply("GET", ITEMS, HttpResponse::json(200, &json!([])));
    let grants = Arc::new(Grants::default());
    let token = grant(&san, "u-1").await;
    grants.hold("u-1", Arc::new(GrantCaller::new(san.clone(), token)));
    connect(&san, "u-1").await;
    let source: Arc<dyn GrantSource> = grants.clone();
    let read = GrantTool::read(source);
    let schema = read.input_schema();
    assert_eq!(
        schema["required"],
        json!(["integration", "endpoint", "goal", "intent"])
    );
    assert_eq!(schema["properties"]["goal"]["maxLength"], 500);
    let input = json!({
        "integration": "keyed",
        "endpoint": "/v1/items",
        "goal": "tidy the backlog",
        "intent": "list the items",
    });
    read.execute(input, &ctx(Some("u-1"))).await.unwrap();
    let id = san.list_grants(ENV).await.unwrap()[0].id;
    let log = san.grant_calls(ENV, id, 10).await.unwrap();
    assert_eq!(log[0].goal.as_deref(), Some("tidy the backlog"));
    assert_eq!(log[0].intent.as_deref(), Some("list the items"));
    // The provider never sees the texts.
    let sent = &http.requests_to(ITEMS)[0];
    assert!(sent.headers.iter().all(|(_, v)| !v.contains("backlog")));
}

#[tokio::test]
async fn a_missing_connection_asks_only_when_there_is_a_connect_page() {
    let input = json!({"integration": "keyed", "endpoint": "/v1/items"});
    for page in [Some(CONNECT_PAGE), None] {
        let (san, http) = service_with(page).await;
        let token = grant(&san, "u-1").await;
        let grants = Arc::new(Grants::default());
        grants.hold("u-1", Arc::new(GrantCaller::new(san.clone(), token)));
        let tool = GrantTool::read(grants.clone());
        let err = tool
            .execute(input.clone(), &ctx(Some("u-1")))
            .await
            .unwrap_err();
        if page.is_some() {
            assert_eq!(err.kind(), ErrorKind::AuthorizationRequired);
            let request = err.authorization().unwrap();
            assert_eq!(request.integration, "keyed");
            let link = request.connect_url.as_deref().unwrap();
            assert!(link.starts_with(CONNECT_PAGE), "{link}");
        } else {
            assert_eq!(err.kind(), ErrorKind::Tool);
            assert_eq!(err.authorization(), None);
            assert!(err.to_string().contains("unknown_provider_config"), "{err}");
        }
        assert_eq!(http.requests_to(ITEMS).len(), 0);
    }
}

/// The test database URL. With no URL, the test skips, but not in CI.
fn database_url() -> Option<String> {
    const DB_ENV: &str = "SAN_MATEO_TEST_DATABASE_URL";
    match std::env::var(DB_ENV) {
        Ok(url) if !url.is_empty() => Some(url),
        _ => {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must set {DB_ENV} to a Postgres URL"
            );
            eprintln!("skipping: set {DB_ENV} to a Postgres URL");
            None
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_connected_resumes_each_wait_of_the_user_on_postgres() {
    use autumn_harvest::migrate;
    use autumn_harvest::pool::{DbRole, EngineDbTimeouts, engine_pool};
    use autumn_harvest::worker::{Worker, WorkerRuntimeConfig};
    use autumn_harvest::{HarvestBuilder, WorkerConfig};
    use autumn_harvest_agent::postgres::{self, PostgresAgents};

    let Some(url) = database_url() else { return };
    migrate::apply(&url, &migrate::embedded()).await.unwrap();
    let pool = engine_pool(&url, 8, DbRole::Hot, &EngineDbTimeouts::default()).unwrap();
    let (san, http) = service().await;
    http.reply(
        "GET",
        ITEMS,
        HttpResponse::json(200, &json!([{"id": 1}, {"id": 2}])),
    );
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let user = format!("u-{nanos}");
    let queue = format!("sm-agent-{nanos}");
    let grants = Arc::new(Grants::default());
    let token = grant(&san, &user).await;
    grants.hold(&user, Arc::new(GrantCaller::new(san.clone(), token)));
    let source: Arc<dyn GrantSource> = grants.clone();
    let harness = AgentHarness::new(script()).tool(Arc::new(GrantTool::read(source)));
    let config = WorkerConfig::default().with_queues([queue.as_str(), "default"]);
    let (registry, _dags, _schedules, config) = postgres::register(HarvestBuilder::new(), harness)
        .worker(config)
        .build()
        .into_worker_parts();
    let mut runtime = WorkerRuntimeConfig::from(config);
    runtime.poll_interval = std::time::Duration::from_millis(25);
    let worker = Arc::new(Worker::new(runtime, Arc::new(registry)).unwrap());
    let running = tokio::spawn({
        let (worker, pool) = (Arc::clone(&worker), pool.clone());
        async move { worker.run(&pool).await }
    });

    let pg = PostgresAgents::single(pool).with_queue(&queue);
    let limit = std::time::Duration::from_secs(60);
    let task = AgentTask::new("list my items").principal(Principal::end_user(user.as_str()));
    let exec = postgres::start(&pg, &task).await.unwrap();
    let state = postgres::wait_run(&pg, exec, limit).await.unwrap();
    assert!(
        matches!(&state, postgres::RunState::WaitingSignal(s) if s.starts_with("tool_authorization:")),
        "{state:?}"
    );
    let end_user = EndUserId::new(user.as_str());
    let waits = waits_for(
        postgres::waiting_authorizations(&pg, &end_user)
            .await
            .unwrap(),
        "keyed",
    );
    assert_eq!(waits.len(), 1, "{waits:?}");
    assert_eq!(waits[0].execution_id, exec);
    let notice = waits[0].notice.as_ref().unwrap();
    assert_eq!(notice.tool, READ_TOOL);
    let link = notice.request.connect_url.as_deref().unwrap();
    assert!(link.starts_with(CONNECT_PAGE), "{link}");
    assert!(link.contains("integration=keyed"), "{link}");
    assert_eq!(
        http.requests_to(ITEMS).len(),
        0,
        "no call before a connection"
    );
    assert_eq!(answer_connected(&pg, &end_user, "crm").await.unwrap(), 0);

    connect(&san, &user).await;
    assert_eq!(answer_connected(&pg, &end_user, "keyed").await.unwrap(), 1);
    let state = postgres::wait_run(&pg, exec, limit).await.unwrap();
    let postgres::RunState::Completed(output) = state else {
        panic!("the run should complete, got {state:?}");
    };
    let report: AgentReport = serde_json::from_value(output).unwrap();
    assert_eq!(report.text, "two items");
    let results = tool_results(&report);
    assert_eq!(results.len(), 1, "{results:?}");
    let result: Value = serde_json::from_str(&results[0]).unwrap();
    assert_eq!(
        result,
        json!({"status": 200, "body": [{"id": 1}, {"id": 2}]})
    );
    let sent = http.requests_to(ITEMS);
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0]
            .headers
            .iter()
            .any(|(k, v)| k == "x-api-key" && v == "api-key-1")
    );
    assert_eq!(answer_connected(&pg, &end_user, "keyed").await.unwrap(), 0);

    worker.shutdown();
    running.abort();
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
