//! The catalog diff: what a new provider catalog changes for the
//! integrations in use, before a restart takes it. A read only. See ADR
//! 0054.
//!
//! A catalog entry tells San Mateo where to send the client secret, the
//! tokens of each connection and the end user. Thus a new catalog is a
//! change of where the credentials go. The diff shows each host that gets
//! a credential under the new entry and did not get it under the old
//! entry, before the change goes live.
//!
//! The diff reads the integrations and counts the connections. It opens no
//! secret and calls no provider.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::SanMateo;
use super::connect::secret_url_templates;
use crate::error::Result;
use crate::policy;
use crate::provider::{Catalog, Provider};
use crate::settings::Settings;

/// The verdict of a new catalog for one provider in use, from the best to
/// the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CatalogVerdict {
    /// The new catalog changes nothing for the provider.
    Same,
    /// A field changes, but no host and no auth mode.
    Changed,
    /// The auth mode changes. The connections stop.
    Breaks,
    /// A new host gets a secret, the tokens or the end user.
    Egress,
    /// The new catalog has no such provider.
    Gone,
}

impl CatalogVerdict {
    /// The verdict of a `policy::CATALOG_*` value.
    const fn of(code: u8) -> Self {
        match code {
            policy::CATALOG_CHANGED => Self::Changed,
            policy::CATALOG_BREAKS => Self::Breaks,
            policy::CATALOG_EGRESS => Self::Egress,
            policy::CATALOG_GONE => Self::Gone,
            _ => Self::Same,
        }
    }

    /// The `policy::CATALOG_*` value of the verdict.
    const fn code(self) -> u8 {
        match self {
            Self::Same => policy::CATALOG_SAME,
            Self::Changed => policy::CATALOG_CHANGED,
            Self::Breaks => policy::CATALOG_BREAKS,
            Self::Egress => policy::CATALOG_EGRESS,
            Self::Gone => policy::CATALOG_GONE,
        }
    }

    /// The name of the verdict in the text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Changed => "changed",
            Self::Breaks => "breaks",
            Self::Egress => "egress",
            Self::Gone => "gone",
        }
    }

    /// Returns `true` when the verdict must stop the new catalog until a
    /// person reads it: `Breaks`, `Egress` and `Gone`.
    #[must_use]
    pub const fn blocks(self) -> bool {
        policy::catalog_blocks(self.code())
    }
}

/// The hosts that one kind of credential goes to: the hosts that the new
/// entry adds, and the hosts that it removes. Sorted.
///
/// A host is the text between `://` and the first `/`, `?` or `#`, with
/// no user part and no port, in lower case. A host that a template sets,
/// for example `${connectionConfig.subdomain}.example.com`, stays as text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostChange {
    /// The hosts that only the new entry has.
    pub added: Vec<String>,
    /// The hosts that only the old entry has.
    pub removed: Vec<String>,
}

impl HostChange {
    fn between(old: &BTreeSet<String>, new: &BTreeSet<String>) -> Self {
        Self {
            added: new.difference(old).cloned().collect(),
            removed: old.difference(new).cloned().collect(),
        }
    }
}

/// What a new catalog changes for one provider in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDiff {
    /// The provider name in the catalog.
    pub provider: String,
    /// The verdict.
    pub verdict: CatalogVerdict,
    /// The old and the new auth mode, when they are not the same.
    pub auth_mode: Option<(String, String)>,
    /// The top-level catalog fields that change, sorted. For example
    /// `token_url` or `proxy`.
    pub changed: Vec<String>,
    /// The hosts that get a secret of the integration: the token URLs and
    /// the refresh URL. For `OAUTH1`, each URL of the entry.
    pub secret_hosts: HostChange,
    /// The hosts that get the tokens of the connections: the proxy base
    /// URL and the verification base URL.
    pub token_hosts: HostChange,
    /// The hosts that get the end user: the authorization URL.
    pub user_hosts: HostChange,
    /// The integrations of the provider, as `environment/key`, sorted.
    pub integrations: Vec<String>,
    /// The connections of these integrations.
    pub connections: usize,
}

/// What a new catalog changes for the integrations in use. See
/// [`SanMateo::catalog_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDiff {
    /// One entry for each provider in use, the worst verdict first, then
    /// by name.
    pub providers: Vec<ProviderDiff>,
}

impl CatalogDiff {
    /// Returns the worst verdict. `Same` when no provider is in use.
    #[must_use]
    pub fn worst(&self) -> CatalogVerdict {
        self.providers
            .iter()
            .map(|p| p.verdict)
            .max()
            .unwrap_or(CatalogVerdict::Same)
    }

    /// Returns `true` when a verdict blocks the new catalog.
    #[must_use]
    pub fn blocks(&self) -> bool {
        self.worst().blocks()
    }

    /// Returns the entry of `provider`.
    #[must_use]
    pub fn provider(&self, provider: &str) -> Option<&ProviderDiff> {
        self.providers.iter().find(|p| p.provider == provider)
    }
}

/// The hosts of a URL template. See [`HostChange`].
fn template_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn hosts<'a>(urls: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    urls.into_iter().filter_map(template_host).collect()
}

/// The three host sets of an entry: secret, token and user hosts. A
/// missing entry has none.
fn host_sets(provider: Option<&Provider>) -> [BTreeSet<String>; 3] {
    let Some(p) = provider else {
        return Default::default();
    };
    let mut token: Vec<&str> = p.base_url().into_iter().collect();
    if let Some(v) = p.proxy.as_ref().and_then(|x| x.verification.as_ref()) {
        token.extend(v.base_url_override.as_deref());
    }
    [
        hosts(secret_url_templates(p)),
        hosts(token),
        hosts(p.authorization_url.as_deref()),
    ]
}

/// The top-level fields of the two entries that are not the same.
fn changed_fields(old: Option<&Provider>, new: Option<&Provider>) -> Vec<String> {
    let (Some(old), Some(new)) = (old, new) else {
        return Vec::new();
    };
    let as_map = |p: &Provider| match serde_json::to_value(p) {
        Ok(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    let (old, new) = (as_map(old), as_map(new));
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter(|k| k.as_str() != "name" && old.get(*k) != new.get(*k))
        .cloned()
        .collect()
}

/// What `new` changes against `old` for one provider. Fills all fields but
/// `integrations` and `connections`.
#[must_use]
fn diff_entry(provider: &str, old: Option<&Provider>, new: Option<&Provider>) -> ProviderDiff {
    let [old_secret, old_token, old_user] = host_sets(old);
    let [new_secret, new_token, new_user] = host_sets(new);
    let secret_hosts = HostChange::between(&old_secret, &new_secret);
    let token_hosts = HostChange::between(&old_token, &new_token);
    let user_hosts = HostChange::between(&old_user, &new_user);
    let auth_mode = match (old, new) {
        (Some(o), Some(n)) if o.auth_mode != n.auth_mode => Some((
            o.auth_mode.as_str().to_owned(),
            n.auth_mode.as_str().to_owned(),
        )),
        _ => None,
    };
    let changed = changed_fields(old, new);
    let egress = !secret_hosts.added.is_empty()
        || !token_hosts.added.is_empty()
        || !user_hosts.added.is_empty();
    let code = policy::catalog_change(
        old.is_some() && new.is_none(),
        egress,
        auth_mode.is_some(),
        !changed.is_empty(),
    );
    ProviderDiff {
        provider: provider.to_owned(),
        verdict: CatalogVerdict::of(code),
        auth_mode,
        changed,
        secret_hosts,
        token_hosts,
        user_hosts,
        integrations: Vec::new(),
        connections: 0,
    }
}

impl SanMateo {
    /// Returns what the catalog `next` changes for the integrations in use,
    /// against the catalog of the service. See ADR 0054.
    ///
    /// The integrations in use are the stored integrations of each
    /// environment of the config, and the integrations of `planned` (a
    /// `[san_mateo]` table that the next start applies). A provider that
    /// no integration uses is not in the diff.
    ///
    /// Use it before a restart with a new catalog file, or with a new
    /// build that has a new built-in catalog. [`CatalogDiff::blocks`] is
    /// `true` when a provider in use is gone, changes its auth mode, or
    /// sends a secret, the tokens or the end user to a new host.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub async fn catalog_diff(
        &self,
        next: &Catalog,
        planned: Option<&Settings>,
    ) -> Result<CatalogDiff> {
        let mut in_use: BTreeMap<String, (BTreeSet<String>, usize)> = BTreeMap::new();
        for env in &self.inner.config.environments {
            for row in self.inner.store.list_integrations(&env.id).await? {
                let count = self
                    .inner
                    .store
                    .list_connection_keys(&env.id, &row.unique_key)
                    .await?
                    .len();
                let entry = in_use.entry(row.provider).or_default();
                entry.0.insert(format!("{}/{}", env.id, row.unique_key));
                entry.1 += count;
            }
        }
        if let Some(settings) = planned {
            let env = settings.environment();
            for i in &settings.integrations {
                let entry = in_use.entry(i.provider.clone()).or_default();
                entry.0.insert(format!("{env}/{}", i.key));
            }
        }
        let mut providers: Vec<ProviderDiff> = in_use
            .into_iter()
            .map(|(name, (integrations, connections))| {
                let old = self.catalog().get(&name);
                let new = next.get(&name);
                let mut diff = diff_entry(&name, old.as_deref(), new.as_deref());
                diff.integrations = integrations.into_iter().collect();
                diff.connections = connections;
                diff
            })
            .collect();
        providers.sort_by(|a, b| {
            b.verdict
                .cmp(&a.verdict)
                .then_with(|| a.provider.cmp(&b.provider))
        });
        Ok(CatalogDiff { providers })
    }
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn write_hosts(f: &mut fmt::Formatter<'_>, kind: &str, change: &HostChange) -> fmt::Result {
    for h in &change.added {
        writeln!(f, "    {kind} host + {h}")?;
    }
    for h in &change.removed {
        writeln!(f, "    {kind} host - {h}")?;
    }
    Ok(())
}

impl fmt::Display for CatalogDiff {
    /// The text of `san-mateo catalog-diff`: one line for each provider
    /// that changes, its facts below it, and the counts. `!` marks a
    /// verdict that blocks.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for p in self
            .providers
            .iter()
            .filter(|p| p.verdict != CatalogVerdict::Same)
        {
            let mark = if p.verdict.blocks() { '!' } else { '~' };
            writeln!(
                f,
                "{mark} {}: {} ({}; {})",
                p.provider,
                p.verdict.as_str(),
                p.integrations.join(", "),
                plural(p.connections, "connection"),
            )?;
            if p.verdict == CatalogVerdict::Gone {
                writeln!(f, "    the new catalog has no such provider")?;
            }
            if let Some((old, new)) = &p.auth_mode {
                writeln!(f, "    auth mode {old} -> {new}")?;
            }
            write_hosts(f, "secret", &p.secret_hosts)?;
            write_hosts(f, "token", &p.token_hosts)?;
            write_hosts(f, "user", &p.user_hosts)?;
            if !p.changed.is_empty() {
                writeln!(f, "    changed: {}", p.changed.join(", "))?;
            }
        }
        let mut counts: Vec<String> = Vec::new();
        for v in [
            CatalogVerdict::Gone,
            CatalogVerdict::Egress,
            CatalogVerdict::Breaks,
            CatalogVerdict::Changed,
            CatalogVerdict::Same,
        ] {
            let n = self.providers.iter().filter(|p| p.verdict == v).count();
            if n > 0 {
                counts.push(format!("{n} {}", v.as_str()));
            }
        }
        if counts.is_empty() {
            write!(f, "No provider in use.")
        } else {
            write!(f, "Providers in use: {}.", counts.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::AuthMode;

    #[test]
    fn template_hosts() {
        assert_eq!(
            template_host("https://a.example.com/x?y#z").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            template_host("https://u:p@A.Example.com:8443").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            template_host("https://${connectionConfig.host}/token").as_deref(),
            Some("${connectionconfig.host}")
        );
        assert_eq!(
            template_host("${connectionConfig.instance_url}/services").as_deref(),
            Some("${connectionconfig.instance_url}")
        );
        assert_eq!(
            template_host("https://[::1]:80/x").as_deref(),
            Some("[::1]")
        );
        assert_eq!(template_host("https:///x"), None);
    }

    #[test]
    fn verdict_codes_round_trip() {
        for v in [
            CatalogVerdict::Same,
            CatalogVerdict::Changed,
            CatalogVerdict::Breaks,
            CatalogVerdict::Egress,
            CatalogVerdict::Gone,
        ] {
            assert_eq!(CatalogVerdict::of(v.code()), v);
        }
    }

    #[test]
    fn an_oauth1_entry_sends_the_consumer_secret_to_each_url() {
        let old = Provider {
            auth_mode: AuthMode::OAuth1,
            request_url: Some("https://api.example.com/request".into()),
            ..Provider::default()
        };
        let new = Provider {
            request_url: Some("https://other.example.net/request".into()),
            ..old.clone()
        };
        let d = diff_entry("o1", Some(&old), Some(&new));
        assert_eq!(d.verdict, CatalogVerdict::Egress);
        assert_eq!(d.secret_hosts.added, ["other.example.net"]);
        assert_eq!(d.changed, ["request_url"]);
    }

    #[test]
    fn no_entry_on_both_sides_is_the_same() {
        let d = diff_entry("x", None, None);
        assert_eq!(d.verdict, CatalogVerdict::Same);
        let empty = CatalogDiff { providers: vec![] };
        assert_eq!(empty.worst(), CatalogVerdict::Same);
        assert_eq!(empty.to_string(), "No provider in use.");
    }
}
