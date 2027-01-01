//! `cargo xtask release`: tag a release commit, draft its GitHub release
//! and publish the crates.
//!
//! This is a manual local command. It refuses to run in CI, and no workflow
//! holds a publish token (ADR 0015). A release job in CI is an attack
//! vector: a compromised action or dependency could publish a crate.
//!
//! Without `--execute`, the command prints the plan and changes nothing.
//! With it, each step skips work that is already done, so a second run
//! after a failure continues where the first one stopped:
//!
//! 1. Check that the commit is on the release branch of the remote.
//! 2. Make a temporary git worktree at the commit. The current checkout
//!    does not change.
//! 3. Read the publishable crates and their versions at the commit. The
//!    tag of each crate is `<name>-v<version>`.
//! 4. Leave out each crate version that crates.io already has. An earlier
//!    release tagged and published it, so its tag can point to an older
//!    commit. A release of only some crates works this way.
//! 5. Make each missing tag of the other crates, and push the tags by name.
//! 6. Draft the GitHub release on the tag of `san-mateo`, or of the first
//!    crate when `san-mateo` is left out, unless one exists.
//! 7. Publish the crates, dependencies first.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use smop::prelude::*;
use smop::serde_json::Value;

use crate::changelog;

/// The crate whose tag names the GitHub release.
const CORE: &str = "san-mateo";

/// Variables that CI systems set. The command refuses to run when one is
/// set.
const CI_VARIABLES: &[&str] = &["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE"];

/// Arguments of `cargo xtask release`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The commit to release. It must be on the release branch.
    #[arg(long)]
    rev: String,
    /// The release notes for the GitHub release, as a Markdown file.
    #[arg(long, required_unless_present = "no_github_release")]
    notes: Option<PathBuf>,
    /// The title of the GitHub release. The default is
    /// `San Mateo <version of san-mateo>`.
    #[arg(long)]
    title: Option<String>,
    /// Make no GitHub release. Tag and publish only.
    #[arg(long)]
    no_github_release: bool,
    /// The git remote.
    #[arg(long, default_value = "origin")]
    remote: String,
    /// The release branch on the remote.
    #[arg(long, default_value = "main")]
    branch: String,
    /// Do the release. Without it, the command prints the plan only.
    #[arg(long)]
    execute: bool,
}

/// One publishable crate of the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// The crate name.
    pub name: String,
    /// The version at the release commit.
    pub version: String,
    /// The names of the workspace crates that it depends on.
    pub deps: BTreeSet<String>,
}

impl Package {
    /// The git tag of this crate version.
    pub fn tag(&self) -> String {
        format!("{}-v{}", self.name, self.version)
    }
}

/// Fails when a CI variable is set. `var` reads one variable.
pub fn refuse_in_ci(var: impl Fn(&str) -> Option<String>) -> Result<()> {
    if let Some(name) = CI_VARIABLES
        .iter()
        .find(|name| var(name).is_some_and(|v| !v.is_empty()))
    {
        bail!("{name} is set: a release runs only by hand on a maintainer machine, never in CI");
    }
    Ok(())
}

/// Reads the publishable workspace crates from `cargo metadata` JSON. A
/// crate with `publish = false` is left out.
pub fn packages(metadata: &str) -> Result<Vec<Package>> {
    let doc: Value = smop::serde_json::from_str(metadata).context("cargo metadata")?;
    let members: BTreeSet<&str> = doc["workspace_members"]
        .as_array()
        .context("cargo metadata has no workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let all = doc["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let publishable: Vec<&Value> = all
        .iter()
        .filter(|p| p["id"].as_str().is_some_and(|id| members.contains(id)))
        .filter(|p| p["publish"].as_array().is_none_or(|r| !r.is_empty()))
        .collect();
    let names: BTreeSet<&str> = publishable
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    publishable
        .iter()
        .map(|p| {
            let name = p["name"].as_str().context("a package has no name")?;
            let version = p["version"].as_str().context("a package has no version")?;
            let deps = p["dependencies"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter(|d| d["kind"].as_str() != Some("dev"))
                .filter_map(|d| d["name"].as_str())
                .filter(|d| names.contains(d) && *d != name)
                .map(str::to_string)
                .collect();
            Ok(Package {
                name: name.to_string(),
                version: version.to_string(),
                deps,
            })
        })
        .collect()
}

/// Orders the crates so that each one comes after its dependencies. Ties
/// keep the order of the input. A cycle is an error.
pub fn publish_order(packages: &[Package]) -> Result<Vec<Package>> {
    let mut left: Vec<&Package> = packages.iter().collect();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    let mut order = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let at = left
            .iter()
            .position(|p| p.deps.iter().all(|d| done.contains(d.as_str())))
            .context("the workspace crates depend on each other in a cycle")?;
        let next = left.remove(at);
        done.insert(&next.name);
        order.push(next.clone());
    }
    Ok(order)
}

/// A temporary git worktree. Drop removes it.
struct Worktree {
    root: PathBuf,
    dir: fs::TempDir,
}

impl Worktree {
    fn add(root: &Path, rev: &str) -> Result<Self> {
        let dir = fs::temp_dir()?;
        git(root)
            .args(["worktree", "add", "--detach"])
            .arg(dir.path())
            .arg(rev)
            .run()?;
        Ok(Self {
            root: root.to_path_buf(),
            dir,
        })
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for Worktree {
    fn drop(&mut self) {
        // The temp dir goes too. A failed remove leaves a stale entry that
        // `git worktree prune` cleans.
        sh::cmd("git")
            .args(["worktree", "remove", "--force"])
            .arg(self.dir.path())
            .dir(&self.root)
            .quiet()
            .run()
            .ok();
    }
}

fn git(dir: &Path) -> sh::CommandBuilder {
    sh::cmd("git").dir(dir).echo()
}

/// The commit that a tag points to, or `None` when the tag is missing.
fn tag_commit(root: &Path, tag: &str) -> Result<Option<String>> {
    let result = sh::cmd("git")
        .args([
            "rev-parse",
            "-q",
            "--verify",
            &format!("refs/tags/{tag}^{{commit}}"),
        ])
        .dir(root)
        .capture()?;
    Ok(result.success().then(|| result.stdout().trim().to_string()))
}

/// True when crates.io has this crate version.
fn on_crates_io(package: &Package) -> Result<bool> {
    let url = format!(
        "https://crates.io/api/v1/crates/{}/{}",
        package.name, package.version
    );
    let res = http::request("GET", &url)
        .header("User-Agent", "san-mateo-xtask-release")
        .send()?;
    match res.status() {
        200 => Ok(true),
        404 => Ok(false),
        status => bail!("crates.io gave {status} for {url}"),
    }
}

/// Splits the crates in publish order into the crates to release and the
/// crates that crates.io already has. `published` asks crates.io.
pub fn split_released(
    order: Vec<Package>,
    mut published: impl FnMut(&Package) -> Result<bool>,
) -> Result<(Vec<Package>, Vec<Package>)> {
    let mut todo = Vec::new();
    let mut done = Vec::new();
    for package in order {
        if published(&package)? {
            done.push(package);
        } else {
            todo.push(package);
        }
    }
    Ok((todo, done))
}

/// The crate whose tag names the GitHub release: `san-mateo` when it is in
/// the release, else the first crate.
pub fn release_crate(todo: &[Package]) -> Option<&Package> {
    todo.iter()
        .find(|p| p.name == CORE)
        .or_else(|| todo.first())
}

/// Prints the plan of a release.
fn print_plan(sha: &str, order: &[Package], done: &[Package], release: Option<&(String, String)>) {
    println!("release of {sha}");
    for package in done {
        println!("on crates.io, left out: {}", package.tag());
    }
    println!("tags, then publish in this order:");
    for package in order {
        println!("  {}", package.tag());
    }
    match release {
        Some((tag, title)) => println!("draft GitHub release {tag}: {title}"),
        None => println!("no GitHub release"),
    }
}

/// Runs the release.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    refuse_in_ci(|name| std::env::var(name).ok())?;
    let status = sh::cmd("git")
        .args(["status", "--porcelain"])
        .dir(root)
        .output()?;
    ensure!(status.trim().is_empty(), "the working tree has changes");
    git(root)
        .args(["fetch", &args.remote, &args.branch])
        .run()?;
    let sha = sh::cmd("git")
        .args(["rev-parse", "--verify", &format!("{}^{{commit}}", args.rev)])
        .dir(root)
        .output()?
        .trim()
        .to_string();
    sh::cmd("git")
        .args(["merge-base", "--is-ancestor", &sha, "FETCH_HEAD"])
        .dir(root)
        .run()
        .with_context(|| format!("{sha} is not on {}/{}", args.remote, args.branch))?;

    let tree = Worktree::add(root, &sha)?;
    let metadata = sh::cargo()
        .args(["metadata", "--locked", "--format-version", "1", "--no-deps"])
        .dir(tree.path())
        .quiet()
        .output()?;
    let all = publish_order(&packages(&metadata)?)?;
    ensure!(
        all.iter().any(|p| p.name == CORE),
        "the workspace has no {CORE} crate"
    );
    let (order, done) = split_released(all, on_crates_io)?;
    let Some(lead) = release_crate(&order) else {
        print_plan(&sha, &order, &done, None);
        println!("crates.io has each crate version: nothing to release");
        return Ok(());
    };
    let release = (!args.no_github_release).then(|| {
        let title = args
            .title
            .clone()
            .unwrap_or_else(|| format!("San Mateo {}", lead.version));
        (lead.tag(), title)
    });
    print_plan(&sha, &order, &done, release.as_ref());
    let entries = changelog::entries(tree.path())?.len();
    if entries > 0 {
        println!("warning: {entries} entries are not in CHANGELOG.md: run cargo xtask changelog");
    }
    if !args.execute {
        println!("dry run: add --execute to release");
        return Ok(());
    }

    for package in &order {
        let tag = package.tag();
        match tag_commit(root, &tag)? {
            Some(commit) if commit == sha => println!("tag {tag} exists"),
            Some(commit) => bail!("tag {tag} points to {commit}, not {sha}"),
            None => git(root)
                .args(["tag", "-a", &tag, "-m", &tag, &sha])
                .run()?,
        }
    }
    git(root)
        .arg("push")
        .arg(&args.remote)
        .args(order.iter().map(|p| format!("refs/tags/{}", p.tag())))
        .run()?;

    if let Some((tag, title)) = &release {
        let exists = sh::cmd("gh")
            .args(["release", "view", tag])
            .dir(root)
            .quiet()
            .success()?;
        if exists {
            println!("GitHub release {tag} exists");
        } else {
            let notes = args.notes.as_ref().context("--notes is required")?;
            sh::cmd("gh")
                .args(["release", "create", tag, "--draft", "--verify-tag"])
                .args(["--target", &sha, "--title", title, "--notes-file"])
                .arg(notes)
                .dir(root)
                .echo()
                .run()?;
        }
    }

    for package in &order {
        sh::cargo()
            .args(["publish", "--locked", "-p", &package.name])
            .dir(tree.path())
            .echo()
            .run()?;
    }
    println!("released {sha}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn package(name: &str, deps: &[&str]) -> Package {
        Package {
            name: name.into(),
            version: "1.0.0".into(),
            deps: deps.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn a_ci_variable_stops_the_release() {
        assert!(refuse_in_ci(|_| None).is_ok());
        assert!(refuse_in_ci(|n| (n == "CI").then(String::new)).is_ok());
        let err = refuse_in_ci(|n| (n == "GITHUB_ACTIONS").then(|| "true".into())).unwrap_err();
        assert!(err.to_string().contains("GITHUB_ACTIONS"));
        assert!(refuse_in_ci(|n| (n == "CI").then(|| "1".into())).is_err());
    }

    #[test]
    fn dependencies_publish_first() {
        let input = [
            package("server", &["core", "pg"]),
            package("core", &[]),
            package("pg", &["core"]),
            package("other", &[]),
        ];
        let names: Vec<String> = publish_order(&input)
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["core", "pg", "server", "other"]);
    }

    #[test]
    fn a_cycle_is_an_error() {
        let input = [package("a", &["b"]), package("b", &["a"])];
        assert!(publish_order(&input).is_err());
    }

    #[test]
    fn a_published_crate_is_left_out_of_the_release() {
        let order = vec![
            package("san-mateo", &[]),
            package("pg", &["san-mateo"]),
            package("plugin", &["pg"]),
        ];
        let (todo, done) = split_released(order, |p| Ok(p.name == "pg")).unwrap();
        let names = |v: &[Package]| v.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&todo), ["san-mateo", "plugin"]);
        assert_eq!(names(&done), ["pg"]);
        assert_eq!(release_crate(&todo).unwrap().name, "san-mateo");
    }

    #[test]
    fn a_release_without_the_core_is_named_by_its_first_crate() {
        let order = vec![
            package("san-mateo", &[]),
            package("harvest", &["san-mateo"]),
            package("plugin", &["san-mateo"]),
        ];
        let (todo, _) = split_released(order, |p| Ok(p.name == "san-mateo")).unwrap();
        assert_eq!(release_crate(&todo).unwrap().name, "harvest");
        let (todo, _) = split_released(todo, |_| Ok(true)).unwrap();
        assert!(release_crate(&todo).is_none());
    }

    #[test]
    fn a_crates_io_error_stops_the_split() {
        let order = vec![package("san-mateo", &[])];
        assert!(split_released(order, |_| bail!("offline")).is_err());
    }

    #[test]
    fn the_tag_has_the_name_and_the_version() {
        assert_eq!(package("san-mateo", &[]).tag(), "san-mateo-v1.0.0");
    }

    #[test]
    fn metadata_keeps_publishable_members_and_their_normal_deps() {
        let json = r#"{
          "workspace_members": ["a 1", "b 1", "x 1"],
          "packages": [
            {"id": "a 1", "name": "a", "version": "0.2.0", "publish": null,
             "dependencies": [{"name": "serde", "kind": null}]},
            {"id": "b 1", "name": "b", "version": "0.3.0", "publish": null,
             "dependencies": [{"name": "a", "kind": null}, {"name": "x", "kind": "dev"}]},
            {"id": "x 1", "name": "x", "version": "0.1.0", "publish": [],
             "dependencies": []},
            {"id": "serde 1", "name": "serde", "version": "1.0.0", "publish": null,
             "dependencies": []}
          ]
        }"#;
        let found = packages(json).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].tag(), "a-v0.2.0");
        assert!(found[0].deps.is_empty());
        assert_eq!(found[1].deps, BTreeSet::from(["a".to_string()]));
    }

    #[test]
    fn the_workspace_releases_san_mateo_first() {
        let metadata = sh::cargo()
            .args(["metadata", "--locked", "--format-version", "1", "--no-deps"])
            .dir(crate::repo_root())
            .quiet()
            .output()
            .unwrap();
        let order = publish_order(&packages(&metadata).unwrap()).unwrap();
        assert_eq!(order[0].name, CORE);
        assert!(order.iter().all(|p| p.name != "xtask"));
        let tags: BTreeMap<String, String> =
            order.iter().map(|p| (p.name.clone(), p.tag())).collect();
        assert_eq!(tags.len(), 8);
        assert!(tags.contains_key("san-mateo-workers"));
    }
}
