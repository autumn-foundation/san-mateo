//! The plan of a `[san_mateo]` integrations table: what
//! `apply_integrations` would do, and which connections lack a scope.
//! ADR 0030.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    Credentials, Error, ImportConnection, IntegrationPatch, NewIntegration, PlanAction, SecretPlan,
    Settings,
};
use serde_json::{Map, Value, json};

const FILE: &str = r#"
environment = "dev"

[[integration]]
key = "crm-main"
provider = "crm"
client_id = "cid"
client_secret_env = "CRM_SECRET"
scopes = ["read", "write"]

[[integration]]
key = "zen"
provider = "zen"
"#;

fn vars(name: &str) -> Option<String> {
    (name == "CRM_SECRET").then(|| "s3cr3t-value".to_owned())
}

fn settings(text: &str) -> Settings {
    Settings::from_toml_str(text).unwrap()
}

async fn import(h: &Harness, id: &str, raw: Value) {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.into()),
                provider_config_key: "crm-main".into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw,
                }),
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_plan_on_an_empty_environment_creates_and_writes_nothing() {
    let h = harness();
    let s = settings(FILE);
    let plan = h
        .san
        .plan_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    assert_eq!(plan.environment, "dev");
    assert_eq!(plan.integrations.len(), 2);
    let crm = &plan.integrations[0];
    assert_eq!(crm.key, "crm-main");
    assert_eq!(crm.action, PlanAction::Create);
    assert_eq!(crm.secret, SecretPlan::Write);
    assert_eq!(crm.scopes_added, vec!["read", "write"]);
    assert_eq!(plan.integrations[1].action, PlanAction::Create);
    assert_eq!(plan.integrations[1].secret, SecretPlan::Keep);
    assert!(plan.can_apply());
    assert_eq!(plan.change_count(), 2);
    // A plan is a read.
    assert!(h.san.list_integrations("dev").await.unwrap().is_empty());
}

#[tokio::test]
async fn a_plan_after_apply_has_no_change() {
    let h = harness();
    let s = settings(FILE);
    h.san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    let plan = h
        .san
        .plan_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    for i in &plan.integrations {
        assert_eq!(i.action, PlanAction::Unchanged, "{}", i.key);
        assert!(!i.client_id_changes);
        assert!(i.scopes_added.is_empty() && i.scopes_removed.is_empty());
    }
    assert_eq!(plan.integrations[0].secret, SecretPlan::Same);
    assert_eq!(plan.change_count(), 0);
    assert!(plan.can_apply());
}

#[tokio::test]
async fn a_plan_shows_each_field_that_apply_changes() {
    let h = harness();
    h.san
        .apply_integrations("dev", &settings(FILE).integrations, vars)
        .await
        .unwrap();
    let changed = settings(
        &FILE
            .replace("client_id = \"cid\"\n", "")
            .replace("[\"read\", \"write\"]", "[\"read\", \"admin\"]"),
    );
    let rotated = |name: &str| (name == "CRM_SECRET").then(|| "new-value".to_owned());
    let plan = h
        .san
        .plan_integrations("dev", &changed.integrations, rotated)
        .await
        .unwrap();
    let crm = &plan.integrations[0];
    assert_eq!(crm.action, PlanAction::Update);
    assert!(crm.client_id_changes);
    assert_eq!(crm.scopes_added, vec!["admin"]);
    assert_eq!(crm.scopes_removed, vec!["write"]);
    assert_eq!(crm.secret, SecretPlan::Write);
    assert_eq!(plan.change_count(), 1);

    // Only the secret is new: that is an update too.
    let plan = h
        .san
        .plan_integrations("dev", &settings(FILE).integrations, rotated)
        .await
        .unwrap();
    assert_eq!(plan.integrations[0].action, PlanAction::Update);
    assert!(!plan.integrations[0].client_id_changes);

    // Only the order of the scopes is new: apply writes it, so it shows.
    let reordered = settings(&FILE.replace("[\"read\", \"write\"]", "[\"write\", \"read\"]"));
    let plan = h
        .san
        .plan_integrations("dev", &reordered.integrations, vars)
        .await
        .unwrap();
    assert_eq!(plan.integrations[0].action, PlanAction::Update);
    assert!(plan.integrations[0].scopes_added.is_empty());
}

#[tokio::test]
async fn a_plan_finds_what_apply_refuses_without_an_error() {
    let h = harness();
    h.san
        .apply_integrations("dev", &settings(FILE).integrations, vars)
        .await
        .unwrap();
    let text = format!(
        "{}\n[[integration]]\nkey = \"x\"\nprovider = \"nope\"\n",
        FILE.replace("provider = \"zen\"", "provider = \"crm\"")
    );
    let plan = h
        .san
        .plan_integrations("dev", &settings(&text).integrations, |_| None)
        .await
        .unwrap();
    assert_eq!(
        plan.integrations[0].secret,
        SecretPlan::Missing("CRM_SECRET".into())
    );
    assert_eq!(
        plan.integrations[1].action,
        PlanAction::ProviderConflict {
            stored: "zen".into()
        }
    );
    assert_eq!(plan.integrations[2].action, PlanAction::UnknownProvider);
    assert!(!plan.can_apply());
    // A blank variable is a missing one, as for apply. The text never
    // shows a value.
    let blank = h
        .san
        .plan_integrations("dev", &settings(FILE).integrations, |_| Some("  ".into()))
        .await
        .unwrap();
    assert_eq!(
        blank.integrations[0].secret,
        SecretPlan::Missing("CRM_SECRET".into())
    );
    let shown = h
        .san
        .plan_integrations("dev", &settings(FILE).integrations, |_| {
            Some("new-value".into())
        })
        .await
        .unwrap()
        .to_string();
    assert!(!shown.contains("new-value") && !shown.contains("s3cr3t"));
}

#[tokio::test]
async fn a_plan_names_the_connections_that_lack_a_new_scope() {
    let h = harness();
    h.san
        .apply_integrations("dev", &settings(FILE).integrations, vars)
        .await
        .unwrap();
    import(
        &h,
        "c-short",
        json!({"access_token": "at", "scope": "read write"}),
    )
    .await;
    import(
        &h,
        "c-comma",
        json!({"access_token": "at", "scope": "read,admin,write"}),
    )
    .await;
    import(&h, "c-silent", json!({"access_token": "at"})).await;

    // The file of today: each connection with a scope record has it all.
    let plan = h
        .san
        .plan_integrations("dev", &settings(FILE).integrations, vars)
        .await
        .unwrap();
    let gaps = &plan.integrations[0].scope_gaps;
    assert_eq!(gaps.connections, 3);
    assert!(gaps.short.is_empty());
    assert_eq!(gaps.unknown, 1);

    let wider =
        settings(&FILE.replace("[\"read\", \"write\"]", "[\"read\", \"write\", \"admin\"]"));
    let plan = h
        .san
        .plan_integrations("dev", &wider.integrations, vars)
        .await
        .unwrap();
    let gaps = &plan.integrations[0].scope_gaps;
    assert_eq!(gaps.connections, 3);
    assert_eq!(gaps.short.len(), 1);
    assert_eq!(gaps.short[0].connection_id, "c-short");
    assert_eq!(gaps.short[0].missing, vec!["admin"]);
    assert_eq!(gaps.unknown, 1);
    let text = plan.to_string();
    assert!(text.contains("c-short (admin)"), "{text}");
    assert!(!text.contains("at\""), "{text}");
    // An integration with no connection has no gap.
    assert_eq!(plan.integrations[1].scope_gaps.connections, 0);
}

#[tokio::test]
async fn a_plan_names_the_integrations_that_the_file_does_not_hold() {
    let h = harness();
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "legacy".into(),
                provider: "crm".into(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h.san
        .update_integration(
            "dev",
            "legacy",
            IntegrationPatch {
                scopes: Some(vec!["read".into()]),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let plan = h
        .san
        .plan_integrations("dev", &settings(FILE).integrations, vars)
        .await
        .unwrap();
    assert_eq!(plan.unmanaged, vec!["legacy"]);
    let text = plan.to_string();
    assert!(text.contains("legacy"), "{text}");
    assert!(text.contains("2 to create"), "{text}");
}

#[tokio::test]
async fn a_plan_for_an_unknown_environment_fails() {
    let h = harness();
    let e = h
        .san
        .plan_integrations("staging", &settings(FILE).integrations, vars)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, Error::Invalid(m) if m.contains("unknown environment")),
        "{e}"
    );
}

#[tokio::test]
async fn a_plan_shows_a_new_app_link() {
    let h = harness();
    let link = |slug: &str| {
        settings(&format!(
            "{FILE}app_link = \"https://github.com/apps/{slug}\"\n"
        ))
    };
    let plan = async |s: &Settings| {
        h.san
            .plan_integrations("dev", &s.integrations, vars)
            .await
            .unwrap()
    };
    h.san
        .apply_integrations("dev", &link("one").integrations, vars)
        .await
        .unwrap();
    let same = plan(&link("one")).await;
    assert_eq!(same.integrations[1].action, PlanAction::Unchanged);
    assert!(!same.integrations[1].app_link_changes);

    let moved = plan(&link("two")).await;
    assert_eq!(moved.integrations[1].action, PlanAction::Update);
    assert!(moved.integrations[1].app_link_changes);
    let text = moved.to_string();
    assert!(text.contains("~ zen (zen): update; app link"), "{text}");

    // Apply keeps the stored link of a file with none, so no change shows.
    let silent = plan(&settings(FILE)).await;
    assert_eq!(silent.integrations[1].action, PlanAction::Unchanged);
}
