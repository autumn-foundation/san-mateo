//! `cargo xtask ci-cache`: the census of the CI caches.
//!
//! GitHub keeps 10 GB of caches for one repository and evicts the least
//! recently used first. A job that finds no cache builds each dependency
//! again. The command reads the job logs of the CI runs in a time window
//! and prints, for each cache, how often a job found it, the median job time
//! with and without it, and its size.
//!
//! Then it replays the same jobs against a model of the cache store: one
//! time as if each branch saves its caches, and one time as if only `main`
//! does. The replay starts with an empty store, so its first jobs miss in
//! both cases. Compare the two replays with each other, and the first with
//! the census to see how well the model fits.
//!
//! The command only reads. It needs `gh` with access to the repository.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use smop::prelude::*;

/// Arguments of `cargo xtask ci-cache`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The first creation time of a run, as `2026-12-24T06:30:00Z`.
    #[arg(long)]
    since: String,
    /// The last creation time of a run.
    #[arg(long)]
    until: String,
    /// The repository on GitHub.
    #[arg(long, default_value = "autumn-foundation/san-mateo")]
    repo: String,
    /// The size of the cache store in MiB. The default is 10 GB in decimal
    /// bytes, the smaller reading of the GitHub limit.
    #[arg(long, default_value_t = 9536)]
    budget: u64,
    /// Caches that the replay leaves out, for example `wasm`.
    #[arg(long, value_delimiter = ',')]
    without: Vec<String>,
}

/// The branch whose caches each other branch can read.
const MAIN: &str = "main";

/// The jobs that a pull request waits on, one after the other, and that
/// restore a cache.
const PATH: &[&str] = &["clippy", "test"];

/// The number of `gh` processes at one time.
const WORKERS: usize = 16;

/// What a job found at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Found {
    /// The cache of the same `Cargo.lock`.
    Full,
    /// The cache of another `Cargo.lock`.
    Part,
    /// No cache.
    Miss,
}

/// One cache that a job asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The full cache key.
    pub key: String,
    /// The key without the hash of the lock files. `None` for a cache with
    /// no fallback key.
    pub prefix: Option<String>,
    /// What the job found.
    pub found: Found,
    /// The size in MiB, when the job read the cache.
    pub mib: Option<u64>,
}

/// One successful job.
#[derive(Debug, Clone)]
pub struct Job {
    /// The run of the job.
    pub run: u64,
    /// The job name.
    pub name: String,
    /// The branch of the run.
    pub branch: String,
    /// The start, in seconds since 1970.
    pub start: i64,
    /// The end, in seconds since 1970.
    pub end: i64,
    /// The caches of the job, in the order of the steps.
    pub lookups: Vec<Lookup>,
}

/// Removes the terminal colors and the time stamp of a log line.
fn plain(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find("\u{1b}[") {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 2..];
        rest = tail.find('m').map_or("", |end| &tail[end + 1..]);
    }
    out.push_str(rest);
    match out.split_once(' ') {
        Some((time, text)) if time.ends_with('Z') && time.contains('T') => text.to_owned(),
        _ => out,
    }
}

/// Reads the cache lookups of one job log: `Swatinem/rust-cache` first
/// prints its key and then the result, and `actions/cache` prints both on
/// one line.
#[must_use]
pub fn lookups(log: &str) -> Vec<Lookup> {
    let mut out: Vec<Lookup> = Vec::new();
    let mut key: Option<String> = None;
    let mut mib = None;
    let mut lines = log.lines().map(plain);
    while let Some(line) = lines.next() {
        let line = line.trim();
        let mut push = |key: &str, prefix: Option<String>, found, mib| {
            // The post step prints the key of the same cache again.
            if !out.iter().any(|l| l.key == key) {
                out.push(Lookup {
                    key: key.to_owned(),
                    prefix,
                    found,
                    mib,
                });
            }
        };
        if line == "Cache Key:" {
            key = lines.next().map(|l| l.trim().to_owned());
        } else if let Some(size) = line.strip_prefix("Cache Size: ~") {
            mib = size.split(' ').next().and_then(|n| n.parse().ok());
        } else if let Some(name) = line.strip_prefix("Cache restored from key: ") {
            push(name, None, Found::Full, mib.take());
        } else if let Some(name) = line.strip_prefix("Cache not found for input keys: ") {
            push(name, None, Found::Miss, None);
        } else {
            let found = if line == "No cache found." {
                Found::Miss
            } else if line.starts_with("Restored from cache key ") {
                if line.ends_with("full match: true.") {
                    Found::Full
                } else {
                    Found::Part
                }
            } else {
                continue;
            };
            if let Some(key) = key.take() {
                let prefix = key.rsplit_once('-').map(|(p, _)| p.to_owned());
                push(&key, prefix, found, mib.take());
            }
        }
    }
    out
}

/// The short name of a cache: the job, without its matrix arguments, and
/// `+N` for a second cache of the job.
fn cache_name(job: &str, index: usize) -> String {
    let short = job
        .split(',')
        .next()
        .unwrap_or(job)
        .replace(" (", "-")
        .replace(')', "");
    if index == 0 {
        short
    } else {
        format!("{short}+{index}")
    }
}

/// The middle value, or `None` for no value.
fn median(mut values: Vec<i64>) -> Option<i64> {
    values.sort_unstable();
    values.get(values.len() / 2).copied()
}

/// The largest size of each cache in the window.
fn sizes(jobs: &[Job]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for job in jobs {
        for (i, lookup) in job.lookups.iter().enumerate() {
            let size = out.entry(cache_name(&job.name, i)).or_insert(0);
            *size = lookup.mib.unwrap_or(0).max(*size);
        }
    }
    out
}

/// Counts of full, partial and missed lookups.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Lookups that found the cache of the same lock file.
    pub full: usize,
    /// Lookups that found the cache of another lock file.
    pub part: usize,
    /// Lookups that found nothing.
    pub miss: usize,
}

impl Counts {
    const fn add(&mut self, found: Found) {
        match found {
            Found::Full => self.full += 1,
            Found::Part => self.part += 1,
            Found::Miss => self.miss += 1,
        }
    }
}

/// Which branches save a `rust-cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Each branch.
    EachBranch,
    /// `main` only.
    MainOnly,
}

/// The model of the GitHub cache store.
#[derive(Debug, Default)]
struct Store {
    /// (branch, key) to (last use, creation, size).
    entries: BTreeMap<(String, String), (i64, i64, u64)>,
}

impl Store {
    /// Finds a cache as GitHub does: the exact key on the branch, then on
    /// `main`, then the newest cache with the prefix.
    fn find(&mut self, branch: &str, lookup: &Lookup, now: i64) -> Found {
        for scope in [branch, MAIN] {
            let id = (scope.to_owned(), lookup.key.clone());
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.0 = now;
                return Found::Full;
            }
        }
        let Some(prefix) = &lookup.prefix else {
            return Found::Miss;
        };
        for scope in [branch, MAIN] {
            let newest = self
                .entries
                .iter_mut()
                .filter(|((b, k), _)| {
                    b == scope && k.rsplit_once('-').is_some_and(|(p, _)| p == prefix)
                })
                .max_by_key(|(_, entry)| entry.1);
            if let Some((_, entry)) = newest {
                entry.0 = now;
                return Found::Part;
            }
        }
        Found::Miss
    }

    /// Saves a cache, then evicts the least recently used over `budget`.
    fn save(&mut self, branch: &str, key: &str, mib: u64, now: i64, budget: u64) {
        self.entries
            .entry((branch.to_owned(), key.to_owned()))
            .or_insert((now, now, mib));
        while self.entries.values().map(|e| e.2).sum::<u64>() > budget {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.0)
                .map(|(id, _)| id.clone())
            else {
                return;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Replays the jobs against the model. Gives what each lookup finds, as
/// (job index, lookup index).
#[must_use]
pub fn replay(
    jobs: &[Job],
    policy: Policy,
    budget: u64,
    without: &[String],
) -> BTreeMap<(usize, usize), Found> {
    let sizes = sizes(jobs);
    // A save at one second comes before a lookup at the same second.
    let mut events = Vec::new();
    for (j, job) in jobs.iter().enumerate() {
        for i in 0..job.lookups.len() {
            if !without.contains(&cache_name(&job.name, i)) {
                events.push((job.start, true, j, i));
                events.push((job.end, false, j, i));
            }
        }
    }
    events.sort_unstable();
    let mut store = Store::default();
    let mut found = BTreeMap::new();
    for (now, is_lookup, j, i) in events {
        let job = &jobs[j];
        let lookup = &job.lookups[i];
        if is_lookup {
            found.insert((j, i), store.find(&job.branch, lookup, now));
            continue;
        }
        // The policy is the `save-if` of rust-cache. actions/cache has no
        // such setting: each branch saves.
        let saves = policy == Policy::EachBranch || lookup.prefix.is_none() || job.branch == MAIN;
        if saves && found.get(&(j, i)) != Some(&Found::Full) {
            let mib = sizes[&cache_name(&job.name, i)];
            store.save(&job.branch, &lookup.key, mib, now, budget);
        }
    }
    found
}

/// The observed median times of one job with each result of its first
/// cache.
fn job_medians(jobs: &[Job], name: &str) -> BTreeMap<Found, i64> {
    [Found::Full, Found::Part, Found::Miss]
        .into_iter()
        .filter_map(|found| {
            let times = jobs
                .iter()
                .filter(|j| j.name == name && j.lookups.first().is_some_and(|l| l.found == found))
                .map(|j| j.end - j.start)
                .collect();
            Some((found, median(times)?))
        })
        .collect()
}

/// The table of the census.
fn census(jobs: &[Job]) -> String {
    let sizes = sizes(jobs);
    let mut counts: BTreeMap<String, Counts> = BTreeMap::new();
    let mut names = BTreeMap::new();
    for job in jobs {
        for (i, lookup) in job.lookups.iter().enumerate() {
            let name = cache_name(&job.name, i);
            counts.entry(name.clone()).or_default().add(lookup.found);
            if i == 0 {
                names.insert(name, job.name.clone());
            }
        }
    }
    let mut out = String::from(
        "| Cache | MiB | Full | Part | Miss | Job s, full | Job s, part | Job s, miss |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for (cache, c) in &counts {
        let medians = names
            .get(cache)
            .map(|name| job_medians(jobs, name))
            .unwrap_or_default();
        let time = |found| {
            medians
                .get(&found)
                .map_or_else(|| "-".to_owned(), ToString::to_string)
        };
        let _ = writeln!(
            out,
            "| {cache} | {} | {} | {} | {} | {} | {} | {} |",
            sizes[cache],
            c.full,
            c.part,
            c.miss,
            time(Found::Full),
            time(Found::Part),
            time(Found::Miss),
        );
    }
    out
}

/// One line of the replay table: the counts of all caches and of each job
/// of the path, and the mean time of the path in one run.
fn replay_row(jobs: &[Job], label: &str, found: &BTreeMap<(usize, usize), Found>) -> String {
    let mut all = Counts::default();
    for f in found.values() {
        all.add(*f);
    }
    let mut row = format!("| {label} | {}/{}/{} |", all.full, all.part, all.miss);
    let mut path = 0;
    for name in PATH {
        let medians = job_medians(jobs, name);
        let mut counts = Counts::default();
        let (mut total, mut n) = (0, 0);
        for (j, job) in jobs.iter().enumerate().filter(|(_, job)| job.name == *name) {
            // A cache that the replay leaves out is a miss.
            let f = found.get(&(j, 0)).copied().unwrap_or(Found::Miss);
            counts.add(f);
            total += medians.get(&f).copied().unwrap_or(job.end - job.start);
            n += 1;
        }
        path += total / n.max(1);
        let _ = write!(row, " {}/{}/{} |", counts.full, counts.part, counts.miss);
    }
    let _ = writeln!(row, " {path} |");
    row
}

/// The full report.
#[must_use]
pub fn report(jobs: &[Job], budget: u64, without: &[String]) -> String {
    let runs: std::collections::BTreeSet<u64> = jobs.iter().map(|j| j.run).collect();
    let sizes = sizes(jobs);
    let set: u64 = sizes.values().sum();
    let kept: u64 = sizes
        .iter()
        .filter(|(name, _)| !without.contains(name))
        .map(|(_, mib)| mib)
        .sum();
    let mut out = format!("{} runs, {} jobs with a cache\n\n", runs.len(), jobs.len());
    out.push_str(&census(jobs));
    let _ = writeln!(
        out,
        "\none full set: {set} MiB, in the replay: {kept} MiB, budget: {budget} MiB\n"
    );
    let _ = writeln!(
        out,
        "| Full/part/miss | All caches | {} | {}, mean s |",
        PATH.join(" | "),
        PATH.join(" + ")
    );
    let _ = writeln!(out, "|---|---|{}---|", "---|".repeat(PATH.len()));
    let observed = jobs
        .iter()
        .enumerate()
        .flat_map(|(j, job)| {
            job.lookups
                .iter()
                .enumerate()
                .map(move |(i, l)| ((j, i), l.found))
        })
        .collect();
    out.push_str(&replay_row(jobs, "observed", &observed));
    for (label, policy, without) in [
        ("replay: each branch saves", Policy::EachBranch, &[][..]),
        ("replay: only main saves", Policy::MainOnly, &[][..]),
        (
            "replay: only main saves, `--without`",
            Policy::MainOnly,
            without,
        ),
    ] {
        out.push_str(&replay_row(
            jobs,
            label,
            &replay(jobs, policy, budget, without),
        ));
    }
    out
}

fn gh(args: &[&str]) -> Result<String> {
    sh::cmd("gh").arg("api").args(args).quiet().output()
}

/// Runs `work` on each item with [`WORKERS`] threads and keeps the order.
fn parallel<T: Sync, U: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<U> + Sync,
) -> Result<Vec<U>> {
    let next = Mutex::new(0..items.len());
    let done = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                loop {
                    let Some(i) = next.lock().ok().and_then(|mut n| n.next()) else {
                        return;
                    };
                    let result = work(&items[i]);
                    if let Ok(mut done) = done.lock() {
                        done.insert(i, result);
                    }
                }
            });
        }
    });
    done.into_inner()
        .map_err(|_| anyhow!("a worker stopped"))?
        .into_values()
        .collect()
}

/// The completed CI runs of the window, as (id, branch).
fn runs(args: &Args) -> Result<Vec<(u64, String)>> {
    let mut out = Vec::new();
    for page in 1.. {
        let text = gh(&[
            &format!(
                "repos/{}/actions/workflows/ci.yml/runs?status=completed&per_page=100&page={page}\
             &created={}..{}",
                args.repo, args.since, args.until
            ),
            "--jq",
            r#".workflow_runs[] | "\(.id)\t\(.head_branch)""#,
        ])?;
        let before = out.len();
        for line in text.lines() {
            let (id, branch) = line.split_once('\t').context("a run with no branch")?;
            out.push((id.parse()?, branch.to_owned()));
        }
        if out.len() - before < 100 {
            break;
        }
    }
    Ok(out)
}

/// The log of one job, from `dir` when an earlier census got it.
fn log(dir: &Path, repo: &str, id: u64) -> Result<String> {
    let path: PathBuf = dir.join(format!("{id}.log"));
    if path.is_file() {
        return Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned());
    }
    let text = gh(&[&format!("repos/{repo}/actions/jobs/{id}/logs")])?;
    std::fs::write(&path, &text)?;
    Ok(text)
}

/// Reads the successful jobs of the window that ask for a cache.
fn collect(root: &Path, args: &Args) -> Result<Vec<Job>> {
    let dir = root.join("target/ci-cache");
    std::fs::create_dir_all(&dir)?;
    let runs = runs(args)?;
    eprintln!("ci-cache: {} runs", runs.len());
    let lists = parallel(&runs, |(run, branch)| {
        let text = gh(&[
            &format!("repos/{}/actions/runs/{run}/jobs?per_page=100", args.repo),
            "--jq",
            r#".jobs[] | select(.conclusion == "success") | "\(.id)\t\(.started_at | fromdateiso8601)\t\(.completed_at | fromdateiso8601)\t\(.name)""#,
        ])?;
        text.lines()
            .map(|line| {
                let mut f = line.splitn(4, '\t');
                let mut next = || f.next().context("a job with a missing field");
                let id: u64 = next()?.parse()?;
                let job = Job {
                    run: *run,
                    start: next()?.parse()?,
                    end: next()?.parse()?,
                    name: next()?.to_owned(),
                    branch: branch.clone(),
                    lookups: Vec::new(),
                };
                Ok((id, job))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let jobs: Vec<(u64, Job)> = lists.into_iter().flatten().collect();
    eprintln!("ci-cache: {} jobs", jobs.len());
    let jobs = parallel(&jobs, |(id, job)| {
        let mut job = job.clone();
        job.lookups = lookups(&log(&dir, &args.repo, *id)?);
        Ok(job)
    })?;
    Ok(jobs.into_iter().filter(|j| !j.lookups.is_empty()).collect())
}

/// Runs the census and the replay.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    let jobs = collect(root, args)?;
    if jobs.is_empty() {
        bail!("no job with a cache in the window");
    }
    print!("{}", report(&jobs, args.budget, &args.without));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIT: &str = "\
2026-12-27T00:32:31.2027019Z \u{1b}[36mCache Key:\u{1b}[0m
2026-12-27T00:32:31.2027623Z     v0-rust-verus-Linux-x64-568426e8-0d5b964f
2026-12-27T00:32:31.4079172Z Cache hit for: v0-rust-verus-Linux-x64-568426e8-0d5b964f
2026-12-27T00:32:34.6985192Z Cache Size: ~262 MB (274597766 B)
2026-12-27T00:32:36.6456249Z Restored from cache key \"v0-rust-verus-Linux-x64-568426e8-0d5b964f\" full match: true.
2026-12-27T00:32:39.4292149Z Cache Size: ~256 MB (268423278 B)
2026-12-27T00:32:41.0141175Z Cache restored from key: verus-eee3
";

    const MISS: &str = "\
2026-12-28T07:54:19.5381505Z Cache Key:
2026-12-28T07:54:19.5381777Z     v0-rust-verus-Linux-x64-568426e8-3bd967c1
2026-12-28T07:54:19.7644269Z No cache found.
2026-12-28T07:54:20.1270832Z Cache not found for input keys: verus-eee3
2026-12-28T08:00:00.9858498Z Cache Key:
2026-12-28T08:00:00.9858808Z     v0-rust-verus-Linux-x64-568426e8-3bd967c1
2026-12-28T08:00:06.6128363Z ... Saving cache ...
";

    #[test]
    fn a_log_gives_each_cache_with_its_result_and_size() {
        let hit = lookups(HIT);
        assert_eq!(hit.len(), 2);
        assert_eq!(hit[0].key, "v0-rust-verus-Linux-x64-568426e8-0d5b964f");
        assert_eq!(
            hit[0].prefix.as_deref(),
            Some("v0-rust-verus-Linux-x64-568426e8")
        );
        assert_eq!((hit[0].found, hit[0].mib), (Found::Full, Some(262)));
        assert_eq!((hit[1].found, hit[1].mib), (Found::Full, Some(256)));
        assert_eq!(hit[1].prefix, None);
        let part = lookups(&HIT.replace("full match: true", "full match: false"));
        assert_eq!(part[0].found, Found::Part);
    }

    #[test]
    fn the_post_step_adds_no_second_lookup() {
        let miss = lookups(MISS);
        assert_eq!(miss.len(), 2);
        assert!(miss.iter().all(|l| l.found == Found::Miss));
    }

    fn job(branch: &str, name: &str, lock: &str, start: i64, mib: u64) -> Job {
        Job {
            run: start.unsigned_abs(),
            name: name.to_owned(),
            branch: branch.to_owned(),
            start,
            end: start + 5,
            lookups: vec![Lookup {
                key: format!("{name}-{lock}"),
                prefix: Some(name.to_owned()),
                found: Found::Miss,
                mib: Some(mib),
            }],
        }
    }

    fn results(jobs: &[Job], policy: Policy, budget: u64) -> Vec<Found> {
        replay(jobs, policy, budget, &[]).into_values().collect()
    }

    #[test]
    fn a_branch_reads_its_own_cache_and_that_of_main() {
        let jobs = [
            job("a", "test", "1", 0, 10),
            job("b", "test", "1", 10, 10),
            job("main", "test", "1", 20, 10),
            job("c", "test", "1", 30, 10),
            job("c", "test", "2", 40, 10),
        ];
        // `b` does not see the cache of `a`. `c` sees the one of `main`.
        assert_eq!(
            results(&jobs, Policy::EachBranch, 100),
            [
                Found::Miss,
                Found::Miss,
                Found::Miss,
                Found::Full,
                Found::Part
            ]
        );
    }

    /// The defect: the saves of the branches evict the cache of `main`.
    #[test]
    fn the_saves_of_branches_evict_the_cache_of_main() {
        let jobs = [
            job("main", "test", "1", 0, 10),
            job("a", "test", "2", 10, 10),
            job("b", "test", "3", 20, 10),
            job("c", "test", "1", 30, 10),
        ];
        // The store holds one cache.
        assert_eq!(
            results(&jobs, Policy::EachBranch, 10),
            [Found::Miss, Found::Part, Found::Miss, Found::Miss]
        );
        assert_eq!(
            results(&jobs, Policy::MainOnly, 10),
            [Found::Miss, Found::Part, Found::Part, Found::Full]
        );
    }

    #[test]
    fn a_cache_that_the_replay_leaves_out_takes_no_space() {
        let jobs = [
            job("main", "test", "1", 0, 10),
            job("main", "wasm", "1", 10, 10),
            job("a", "test", "1", 20, 10),
        ];
        let all = replay(&jobs, Policy::MainOnly, 10, &[]);
        assert_eq!(all[&(2, 0)], Found::Miss);
        let less = replay(&jobs, Policy::MainOnly, 10, &["wasm".to_owned()]);
        assert_eq!(less[&(2, 0)], Found::Full);
        assert!(!less.contains_key(&(1, 0)));
    }

    #[test]
    fn the_report_shows_the_counts_and_the_set() {
        let mut hit = job("a", "test", "1", 20, 10);
        hit.lookups[0].found = Found::Full;
        let jobs = [job("main", "test", "1", 0, 10), hit];
        let text = report(&jobs, 100, &[]);
        assert!(
            text.contains("| test | 10 | 1 | 0 | 1 | 5 | - | 5 |"),
            "{text}"
        );
        assert!(text.contains("one full set: 10 MiB"), "{text}");
        assert!(text.contains("| observed | 1/0/1 |"), "{text}");
    }

    #[test]
    fn a_matrix_job_has_a_short_name() {
        assert_eq!(
            cache_name("wheels (ubuntu-latest, --sdist)", 0),
            "wheels-ubuntu-latest"
        );
        assert_eq!(
            cache_name("wheels (windows-latest)", 0),
            "wheels-windows-latest"
        );
        assert_eq!(cache_name("verus", 1), "verus+1");
    }
}
