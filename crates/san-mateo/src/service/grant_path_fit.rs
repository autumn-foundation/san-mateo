//! The path fit of a grant: the path patterns that its call log shows. A
//! read only. See ADR 0055.
//!
//! The fit of ADR 0038 finds the access, the methods and the tools that an
//! agent used. This module finds the paths. It changes each segment that
//! looks like an id into `*`. While the list is too long, it joins the
//! patterns that differ in one segment, the largest groups first. The
//! Verus spec proves that a join matches each path of both patterns
//! ([`crate::policy::path_seg_join`]). A pattern stays only when the grant
//! covers it, so the fit never adds a path.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::grant_rules::{MAX_PATH_PATTERN, call_segments};
use super::{FitChange, GrantFit, IntegrationFit, SanMateo};
use crate::error::Result;
use crate::policy::{
    FIT_DROP, SEG_ONE, SEG_REST, path_glob_covers, path_glob_matches, path_seg_join,
};
use crate::store::GrantIntegration;

/// The most path patterns that the path fit suggests for one integration.
/// A person must be able to read the list.
pub const MAX_FIT_PATHS: usize = 16;

/// The most segments of a path that the path fit reads. It bounds the work
/// of one request.
pub const MAX_FIT_SEGMENTS: usize = 32;

/// The group sizes for a join, in order. A place with many different texts
/// is more likely an id than a place with two.
const GROUP_SIZES: [usize; 4] = [16, 8, 4, 2];

/// One suggested path pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitPath {
    /// The pattern, for a path list of a grant (ADR 0047).
    pub path: String,
    /// The allowed calls that it matches. A call counts for the first
    /// pattern that matches it.
    pub calls: u64,
    /// The different paths of those calls.
    pub distinct_paths: usize,
}

/// Why the path fit keeps the paths of the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathsKept {
    /// A past call has a path that no pattern matches, for example one
    /// with an encoded slash.
    NotPlain,
    /// A past call has a path that is too long for a pattern.
    TooLong,
    /// The past paths need more than [`MAX_FIT_PATHS`] patterns.
    TooVaried,
}

impl PathsKept {
    /// The name in the JSON reply.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotPlain => "not_plain",
            Self::TooLong => "too_long",
            Self::TooVaried => "too_varied",
        }
    }
}

/// The path fit of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPathFit {
    /// The fit of the access, the methods and the tools.
    pub fit: GrantFit,
    /// The suggested paths, one entry for each entry of
    /// [`GrantFit::integrations`], in the same order.
    pub paths: Vec<std::result::Result<Vec<FitPath>, PathsKept>>,
}

impl GrantPathFit {
    fn new(fit: GrantFit) -> Self {
        let paths = fit
            .integrations
            .iter()
            .map(|i| fit_paths(&i.used_paths, i.paths.as_deref()))
            .collect();
        Self { fit, paths }
    }

    /// The integrations of the narrowest grant, with their paths: a body
    /// for `POST /grants/narrow`. An integration that keeps the paths of
    /// the grant has no path list here. Empty for an unused grant.
    #[must_use]
    pub fn narrow(&self) -> Vec<GrantIntegration> {
        self.fit
            .integrations
            .iter()
            .zip(&self.paths)
            .filter(|(i, _)| i.fit != FIT_DROP)
            .map(|(i, paths)| GrantIntegration {
                paths: paths
                    .as_ref()
                    .ok()
                    .map(|list| list.iter().map(|p| p.path.clone()).collect()),
                ..i.narrowed()
            })
            .collect()
    }

    /// What the path fit suggests for the whole grant.
    #[must_use]
    pub fn change(&self) -> FitChange {
        let narrower = self
            .fit
            .integrations
            .iter()
            .zip(&self.paths)
            .any(|(i, paths)| paths.as_ref().is_ok_and(|list| fewer_paths(i, list)));
        match self.fit.change() {
            FitChange::None if narrower => FitChange::Narrow,
            change => change,
        }
    }
}

/// Returns `true` when `list` does not cover each path of the grant.
fn fewer_paths(i: &IntegrationFit, list: &[FitPath]) -> bool {
    let Some(granted) = &i.paths else {
        return true;
    };
    let mut names = Names::default();
    let fitted: Vec<Pattern> = list.iter().map(|p| names.pattern(&p.path)).collect();
    granted.iter().any(|g| !covered(&fitted, &names.pattern(g)))
}

/// A path pattern as segment ids for [`path_glob_matches`].
type Pattern = Vec<u128>;

/// Gives each literal segment text one id, from 2 up.
#[derive(Default)]
struct Names<'a> {
    ids: HashMap<&'a str, u128>,
    texts: Vec<&'a str>,
}

impl<'a> Names<'a> {
    fn id(&mut self, text: &'a str) -> u128 {
        *self.ids.entry(text).or_insert_with(|| {
            self.texts.push(text);
            self.texts.len() as u128 + 1
        })
    }

    /// The segments of a pattern of a path list.
    fn pattern(&mut self, pattern: &'a str) -> Pattern {
        call_segments(pattern)
            .unwrap_or_default()
            .into_iter()
            .map(|s| match s {
                "*" => SEG_ONE,
                "**" => SEG_REST,
                literal => self.id(literal),
            })
            .collect()
    }

    /// The text of a pattern.
    fn text(&self, pattern: &[u128]) -> String {
        let segments: Vec<&str> = pattern
            .iter()
            .map(|id| match *id {
                SEG_ONE => "*",
                SEG_REST => "**",
                id => usize::try_from(id - 2)
                    .ok()
                    .and_then(|at| self.texts.get(at))
                    .copied()
                    .unwrap_or("*"),
            })
            .collect();
        format!("/{}", segments.join("/"))
    }
}

/// Returns `true` when a pattern of `list` covers `pattern`.
fn covered(list: &[Pattern], pattern: &[u128]) -> bool {
    list.iter().any(|q| path_glob_covers(q, pattern))
}

/// Returns `true` when a segment looks like the id of one resource: digits
/// only, a UUID, a hash in hex, or 8 or more letters, digits and `_` with
/// an upper case letter and a digit.
///
/// The rule misses ids on purpose. A missed id gives a narrower pattern,
/// and the owner sees it in the list. A name that looks like an id, for
/// example a repository `web-2024`, must not become `*`.
fn looks_like_id(s: &str) -> bool {
    let has = |f: fn(&u8) -> bool| s.as_bytes().iter().any(f);
    let all = |f: fn(&u8) -> bool| !s.is_empty() && s.as_bytes().iter().all(f);
    all(u8::is_ascii_digit)
        || (s.len() == 36 && uuid::Uuid::try_parse(s).is_ok())
        || (s.len() >= 8
            && has(u8::is_ascii_digit)
            && (all(u8::is_ascii_hexdigit)
                || (has(u8::is_ascii_uppercase)
                    && all(|b| b.is_ascii_alphanumeric() || *b == b'_'))))
}

/// The path with `*` for each segment that looks like an id. A path that is
/// not plain ([`call_segments`]) stays as it is.
pub(super) fn path_shape(path: &str) -> String {
    let Some(segments) = call_segments(path) else {
        return path.to_owned();
    };
    let shape: Vec<&str> = segments
        .into_iter()
        .map(|s| if looks_like_id(s) { "*" } else { s })
        .collect();
    format!("/{}", shape.join("/"))
}

/// Joins patterns that differ in one segment only, until the list has at
/// most [`MAX_FIT_PATHS`]. Larger groups go first, then later segments. A
/// join that the grant does not cover is not made.
fn join_groups(mut set: BTreeSet<Pattern>, granted: Option<&[Pattern]>) -> BTreeSet<Pattern> {
    let longest = set.iter().map(Vec::len).max().unwrap_or(0);
    for size in GROUP_SIZES {
        for at in (0..longest).rev() {
            if set.len() <= MAX_FIT_PATHS {
                return set;
            }
            let mut groups: BTreeMap<Pattern, Vec<Pattern>> = BTreeMap::new();
            for p in set.iter().filter(|p| at < p.len()) {
                let mut rest = p.clone();
                rest[at] = SEG_ONE;
                groups.entry(rest).or_default().push(p.clone());
            }
            for members in groups.into_values().filter(|m| m.len() >= size) {
                let Some(join) = members.iter().cloned().reduce(|a, b| {
                    a.iter()
                        .zip(&b)
                        .map(|(x, y)| path_seg_join(*x, *y))
                        .collect()
                }) else {
                    continue;
                };
                if granted.is_none_or(|g| covered(g, &join)) {
                    for m in &members {
                        set.remove(m);
                    }
                    set.insert(join);
                }
            }
        }
    }
    set
}

/// The path patterns that match each path of `used`, the paths of allowed
/// calls with their number of calls. `granted` is the path list of the
/// grant. Each pattern has a cover in it.
fn fit_paths(
    used: &BTreeMap<String, u64>,
    granted: Option<&[String]>,
) -> std::result::Result<Vec<FitPath>, PathsKept> {
    let mut names = Names::default();
    let granted: Option<Vec<Pattern>> =
        granted.map(|list| list.iter().map(|p| names.pattern(p)).collect());
    let granted = granted.as_deref();
    let mut paths: Vec<(Pattern, u64)> = Vec::with_capacity(used.len());
    let mut set: BTreeSet<Pattern> = BTreeSet::new();
    for (path, calls) in used {
        let segments = call_segments(path).ok_or(PathsKept::NotPlain)?;
        if segments.len() > MAX_FIT_SEGMENTS {
            return Err(PathsKept::TooLong);
        }
        let literal: Pattern = segments.iter().map(|s| names.id(s)).collect();
        // A pattern cannot hold a literal `*`.
        let plain = |id: u128, s: &str| if s.contains('*') { SEG_ONE } else { id };
        let general: Pattern = literal
            .iter()
            .zip(&segments)
            .map(|(id, s)| {
                if looks_like_id(s) {
                    SEG_ONE
                } else {
                    plain(*id, s)
                }
            })
            .collect();
        // The grant allowed the call, so it covers the exact path.
        set.insert(if granted.is_none_or(|g| covered(g, &general)) {
            general
        } else {
            literal
                .iter()
                .zip(&segments)
                .map(|(id, s)| plain(*id, s))
                .collect()
        });
        paths.push((literal, *calls));
    }
    let set = join_groups(set, granted);
    if set.len() > MAX_FIT_PATHS {
        return Err(PathsKept::TooVaried);
    }
    let mut list: Vec<(Pattern, FitPath)> = set
        .iter()
        .filter(|p| !set.iter().any(|q| q != *p && path_glob_covers(q, p)))
        .map(|p| {
            let path = FitPath {
                path: names.text(p),
                calls: 0,
                distinct_paths: 0,
            };
            (p.clone(), path)
        })
        .collect();
    if list.iter().any(|(_, p)| p.path.len() > MAX_PATH_PATTERN) {
        return Err(PathsKept::TooLong);
    }
    list.sort_by(|(_, a), (_, b)| a.path.cmp(&b.path));
    for (path, calls) in &paths {
        if let Some((_, p)) = list.iter_mut().find(|(p, _)| path_glob_matches(p, path)) {
            p.calls += calls;
            p.distinct_paths += 1;
        }
    }
    Ok(list.into_iter().map(|(_, p)| p).collect())
}

impl SanMateo {
    /// Finds the narrowest grant that allows each call of the grant `id`
    /// and of each grant that was narrowed from it, with path patterns. It
    /// reads what [`SanMateo::grant_fit`] reads. It writes nothing and
    /// holds no token.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownGrant`]. Store errors.
    pub async fn grant_path_fit(&self, env: &str, id: uuid::Uuid) -> Result<GrantPathFit> {
        Ok(GrantPathFit::new(self.grant_fit(env, id).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::grant_rules::{checked_rules, path_allowed};

    fn used(paths: &[&str]) -> BTreeMap<String, u64> {
        paths.iter().map(|p| ((*p).to_owned(), 1)).collect()
    }

    fn list(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_owned()).collect()
    }

    fn fitted(paths: &[&str], granted: Option<&[&str]>) -> Vec<String> {
        let granted = granted.map(list);
        fit_paths(&used(paths), granted.as_deref())
            .unwrap()
            .into_iter()
            .map(|p| p.path)
            .collect()
    }

    #[test]
    fn an_id_is_an_id_and_a_name_is_a_name() {
        for id in [
            "12",
            "0b5c9a8e-52a4-4a0e-9a55-3f1f6c0e7d11",
            "9f86d081",
            "aab535b0c1d2",
            "C024BE91L",
            "cus_NffrFeUfNV2Hib",
        ] {
            assert!(looks_like_id(id), "{id}");
        }
        for name in [
            "",
            "v3",
            "web",
            "web-2024",
            "project2024",
            "2024-10",
            "oauth2",
            "deadbeef",
            "README",
            "ISSUE_COMMENTS",
            "a%2012",
        ] {
            assert!(!looks_like_id(name), "{name}");
        }
    }

    #[test]
    fn names_stay_and_ids_become_a_wildcard() {
        assert_eq!(
            fitted(&["/", "/repos/a/1", "/repos/b/2", "/repos/b/3/"], None),
            ["/", "/repos/a/*", "/repos/b/*", "/repos/b/*/"]
        );
        // A pattern cannot name a `*`.
        assert_eq!(fitted(&["/a/b*c", "/a/**"], None), ["/a/*"]);
    }

    #[test]
    fn a_pattern_that_another_covers_goes() {
        let got = fit_paths(&used(&["/notes/12", "/notes/x*"]), None).unwrap();
        assert_eq!(
            got,
            [FitPath {
                path: "/notes/*".to_owned(),
                calls: 2,
                distinct_paths: 2
            }]
        );
    }

    #[test]
    fn a_long_list_is_joined_only_where_the_grant_allows_it() {
        let names: Vec<String> = (0..20).map(|n| format!("/users/u-{n}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(fitted(&names, None), ["/users/*"]);
        assert_eq!(fitted(&names, Some(&["/users/**"])), ["/users/*"]);
        // The grant names each user, so no join is in the grant.
        assert_eq!(
            fit_paths(&used(&names), Some(&list(&names))),
            Err(PathsKept::TooVaried)
        );
        // At the limit, each name stays.
        assert_eq!(fitted(&names[..MAX_FIT_PATHS], None).len(), MAX_FIT_PATHS);
    }

    #[test]
    fn paths_that_a_list_cannot_say_keep_the_grant() {
        let why = |path: &str| fit_paths(&used(&[path]), None).unwrap_err().name();
        assert_eq!(why("/a//b"), "not_plain");
        assert_eq!(why(&format!("/{}", "a".repeat(512))), "too_long");
        assert_eq!(why(&"/a".repeat(MAX_FIT_SEGMENTS + 1)), "too_long");
        assert_eq!(PathsKept::TooVaried.name(), "too_varied");
    }

    proptest::proptest! {
        /// The two promises of the fit: it allows each past path, and it
        /// allows no path that the grant refuses.
        #[test]
        fn the_fit_keeps_each_past_path_and_never_widens(
            paths in proptest::collection::vec(r"(/(a|b|c|d|e|12|7|x\*)){0,4}/?", 0..60),
            probes in proptest::collection::vec(r"(/(a|b|c|z|12|99)){0,4}/?", 20),
            patterns in proptest::option::of(
                proptest::collection::vec(r"(/(a|b|12|\*)){0,3}(/\*\*)?", 1..6)),
        ) {
            let granted: Option<Vec<String>> = patterns.map(|list| {
                list.iter().map(|p| if p.is_empty() { "/".to_owned() } else { p.clone() }).collect()
            });
            let past: BTreeMap<String, u64> = paths
                .iter()
                .filter(|p| path_allowed(granted.as_deref(), p))
                .map(|p| (p.clone(), 1))
                .collect();
            if let Ok(fit) = fit_paths(&past, granted.as_deref()) {
                let list: Vec<String> = fit.iter().map(|p| p.path.clone()).collect();
                proptest::prop_assert!(list.len() <= MAX_FIT_PATHS);
                for p in past.keys() {
                    proptest::prop_assert!(path_allowed(Some(&list), p), "{p} not in {list:?}");
                }
                for p in &probes {
                    if path_allowed(Some(&list), p) {
                        proptest::prop_assert!(path_allowed(granted.as_deref(), p), "{p}");
                    }
                }
                let calls: u64 = fit.iter().map(|p| p.calls).sum();
                proptest::prop_assert_eq!(calls, past.len() as u64);
                // The list goes into a grant as it is.
                let rules = checked_rules(GrantIntegration {
                    paths: Some(list.clone()),
                    ..GrantIntegration::new("k", false)
                });
                proptest::prop_assert_eq!(rules.unwrap().paths, Some(list));
            }
        }
    }
}
