//! Encryption key rotation: which key seals the stored values, and the
//! re-seal of the values of the old keys. ADR 0052.
//!
//! No HTTP route gives these: the key ring serves each environment, and an
//! API key is for one environment.

use std::collections::BTreeMap;
use std::fmt;

use crate::crypto::{aad, sealed_key_id, sealed_start};
use crate::error::Result;
use crate::model::ConnectionKey;
use crate::policy;
use crate::store::{SealedChange, SealedColumn, SealedValue};

use super::SanMateo;

/// The most sealed values in one store call.
const PAGE: u32 = 100;

/// What an encryption key still does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// The key seals each new value.
    Active,
    /// The key is not active, and stored values need it.
    InUse,
    /// No stored value needs the key, but the lookup hashes do. Keep it.
    Lookup,
    /// Nothing needs the key. The key ring can drop it.
    Unused,
    /// Stored values name the key, and the key ring does not hold it. They
    /// do not open.
    Missing,
}

impl KeyState {
    /// The name to show.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::InUse => "in use",
            Self::Lookup => "lookup",
            Self::Unused => "unused",
            Self::Missing => "missing",
        }
    }

    const fn from_policy(state: u8) -> Self {
        match state {
            policy::KEY_ACTIVE => Self::Active,
            policy::KEY_IN_USE => Self::InUse,
            policy::KEY_LOOKUP => Self::Lookup,
            policy::KEY_UNUSED => Self::Unused,
            _ => Self::Missing,
        }
    }
}

/// One encryption key and the stored values that name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUse {
    /// The key id. Empty for the values that name no key: San Mateo did not
    /// seal them, or they are damaged.
    pub id: String,
    /// What the key still does.
    pub state: KeyState,
    /// The number of values in each column. A column with none is absent.
    pub sealed: BTreeMap<SealedColumn, u64>,
}

impl KeyUse {
    /// The number of values in all columns.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.sealed.values().fold(0, |a, n| a.saturating_add(*n))
    }
}

/// The encryption keys of the key ring and of the stored values, sorted by
/// id. Its `Display` has one line for each key and shows no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReport {
    /// The keys.
    pub keys: Vec<KeyUse>,
}

impl KeyReport {
    /// Returns `true` when the active key seals each stored value.
    #[must_use]
    pub fn all_active(&self) -> bool {
        self.keys
            .iter()
            .all(|k| k.state == KeyState::Active || k.total() == 0)
    }
}

impl fmt::Display for KeyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, key) in self.keys.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            let id = if key.id.is_empty() {
                "(no key id)"
            } else {
                &key.id
            };
            write!(f, "{id}: {}; {} values", key.state.as_str(), key.total())?;
            for (i, (column, n)) in key.sealed.iter().enumerate() {
                let sep = if i == 0 { " (" } else { ", " };
                write!(f, "{sep}{n} {}", column.plural())?;
            }
            if !key.sealed.is_empty() {
                f.write_str(")")?;
            }
            f.write_str(match key.state {
                KeyState::Active => "",
                KeyState::InUse => "; re-seal them before you remove the key",
                KeyState::Lookup => "; keep the key for the lookup hashes",
                KeyState::Unused => "; you can remove the key",
                KeyState::Missing => "; the key ring has no key that opens them",
            })?;
        }
        Ok(())
    }
}

/// What a re-seal did, and the keys after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResealReport {
    /// The values that the active key now seals.
    pub resealed: u64,
    /// The values that a write changed or removed during the re-seal.
    pub changed: u64,
    /// The credentials that another process refreshed at that time. Run
    /// the re-seal again for them.
    pub busy: u64,
    /// The values that do not open: the key ring does not hold the key, or
    /// the value is damaged or from another row. They stay as they are.
    pub unreadable: u64,
    /// The keys after the re-seal.
    pub keys: KeyReport,
}

impl fmt::Display for ResealReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} re-sealed, {} changed at the same time, {} busy, {} unreadable\n{}",
            self.resealed, self.changed, self.busy, self.unreadable, self.keys
        )
    }
}

fn value_aad(column: SealedColumn, row: &[String]) -> Vec<u8> {
    let mut parts = vec![column.aad_label()];
    parts.extend(row.iter().map(String::as_str));
    aad(&parts)
}

impl SanMateo {
    /// Counts the stored values of each encryption key, in all
    /// environments, and tells which keys the key ring can drop. It only
    /// reads. It reads each sealed value of the store, so it is a command
    /// for an operator and not for a request.
    ///
    /// The answer is for this process and this moment. Another process
    /// whose active key is an old key can seal new values with it.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn encryption_keys(&self) -> Result<KeyReport> {
        let ring = &self.inner.keys;
        let mut found: BTreeMap<String, BTreeMap<SealedColumn, u64>> = ring
            .key_ids()
            .map(|id| (id.to_owned(), BTreeMap::new()))
            .collect();
        for column in SealedColumn::ALL {
            for (id, n) in self.inner.store.count_sealed(column).await? {
                // The text of a value that names no key can be a secret.
                let id = sealed_key_id(&sealed_start(&id))
                    .unwrap_or_default()
                    .to_owned();
                let count = found.entry(id).or_default().entry(column).or_insert(0);
                *count = count.saturating_add(n);
            }
        }
        let keys = found
            .into_iter()
            .map(|(id, sealed)| {
                let mut key = KeyUse {
                    id,
                    state: KeyState::Missing,
                    sealed,
                };
                key.state = KeyState::from_policy(policy::key_state(
                    ring.key_ids().any(|k| k == key.id),
                    key.id == ring.active_key_id(),
                    key.id == ring.lookup_key_id(),
                    key.total(),
                ));
                key
            })
            .collect();
        Ok(KeyReport { keys })
    }

    /// Seals each stored value of an old encryption key again, with the
    /// active key, in all environments. It changes no other field and no
    /// plaintext. It is safe while the servers run, and safe to run again.
    ///
    /// First give each process a key ring that holds the active key.
    ///
    /// # Errors
    ///
    /// Store errors. The values that are re-sealed before an error stay
    /// re-sealed.
    pub async fn reseal(&self) -> Result<ResealReport> {
        let mut report = ResealReport {
            resealed: 0,
            changed: 0,
            busy: 0,
            unreadable: 0,
            keys: KeyReport { keys: Vec::new() },
        };
        let skip = sealed_start(self.inner.keys.active_key_id());
        for column in SealedColumn::ALL {
            let mut after: Option<Vec<String>> = None;
            loop {
                let page = self
                    .inner
                    .store
                    .list_sealed(column, &skip, after.as_deref(), PAGE)
                    .await?;
                let Some(last) = page.last() else { break };
                after = Some(last.row.clone());
                self.reseal_page(column, page, &mut report).await?;
            }
        }
        report.keys = self.encryption_keys().await?;
        Ok(report)
    }

    async fn reseal_page(
        &self,
        column: SealedColumn,
        page: Vec<SealedValue>,
        report: &mut ResealReport,
    ) -> Result<()> {
        let mut changes = Vec::with_capacity(page.len());
        for SealedValue { row, sealed } in page {
            let aad = value_aad(column, &row);
            let Ok(plain) = self.inner.keys.open(&sealed, &aad) else {
                report.unreadable += 1;
                continue;
            };
            changes.push(SealedChange {
                to: self.inner.keys.seal(&plain, &aad)?,
                row,
                from: sealed,
            });
        }
        if column != SealedColumn::Credentials {
            return self.write_seals(column, changes, report).await;
        }
        // A refresh drops its new tokens when the stored credentials are not
        // the ones that it read. So no refresh of the connection can run
        // during this write.
        for change in changes {
            let [env, integration, connection_id] = change.row.as_slice() else {
                continue;
            };
            let key = ConnectionKey::new(integration, connection_id);
            let env = env.clone();
            let write = self.write_seals(column, vec![change], report);
            if self.without_refresh(&env, &key, write).await?.is_none() {
                report.busy += 1;
            }
        }
        Ok(())
    }

    async fn write_seals(
        &self,
        column: SealedColumn,
        changes: Vec<SealedChange>,
        report: &mut ResealReport,
    ) -> Result<()> {
        let sent = u64::try_from(changes.len()).unwrap_or(u64::MAX);
        let written = self.inner.store.replace_sealed(column, changes).await?;
        report.resealed += written;
        report.changed += sent.saturating_sub(written);
        Ok(())
    }
}
