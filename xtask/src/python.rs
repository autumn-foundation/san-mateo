//! `cargo xtask python`: build, test and publish the Python wheel of
//! `crates/san-mateo-python` (ADR 0019).
//!
//! Each command makes its own virtual environment under `target/python/`
//! with pinned tool versions, so a run does not depend on the packages of
//! the machine. CI runs `wheel` and `test`. `publish` is a manual local
//! command, like `cargo xtask release`: it refuses to run in CI, and no
//! workflow holds a PyPI token.

use std::path::{Path, PathBuf};

use smop::prelude::*;

/// The build backend. The same pin as `requires` in `pyproject.toml`
/// allows.
const MATURIN: &str = "maturin==1.16.0";
/// The test runner.
const PYTEST: &str = "pytest==9.2.0";
/// The zig linker for a manylinux wheel. maturin needs a zig version that
/// it supports, so it is pinned with maturin.
const ZIG: &str = "ziglang==0.17.1";

/// The directory of the crate.
const CRATE_DIR: &str = "crates/san-mateo-python";
/// The name of the distribution on PyPI, in the form of a file name.
const DIST_NAME: &str = "san_mateo";

/// The commands of `cargo xtask python`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Build the bindings into a virtual environment and run the Python
    /// tests. With `--wheels`, install the wheel from that directory
    /// instead, as a user does.
    Test(TestArgs),
    /// Build the release wheel of this platform, and the sdist with
    /// `--sdist`. On Linux, `--manylinux` links with zig for that glibc.
    Wheel(WheelArgs),
    /// Upload the wheels and the sdist to PyPI. A manual local command: it
    /// refuses to run in CI.
    Publish(PublishArgs),
    /// Follow the quick start of the package README in an empty directory
    /// and a new virtual environment, and check each step. Needs port 3003.
    Quickstart(QuickstartArgs),
}

/// Arguments of `cargo xtask python quickstart`.
#[derive(Debug, clap::Args)]
pub struct QuickstartArgs {
    /// The Python interpreter of the virtual environment.
    #[arg(long, default_value = default_python())]
    python: String,
    /// Install the wheel from this directory, not `san-mateo` from PyPI.
    #[arg(long)]
    wheels: Option<PathBuf>,
}

/// Arguments of `cargo xtask python test`.
#[derive(Debug, clap::Args)]
pub struct TestArgs {
    /// The Python interpreter of the virtual environment.
    #[arg(long, default_value = default_python())]
    python: String,
    /// Test the wheel for this platform from this directory, not a
    /// development build.
    #[arg(long, conflicts_with = "coverage")]
    wheels: Option<PathBuf>,
    /// Build with `cargo llvm-cov` instrumentation and fail when the Python
    /// tests run less than this percent of the lines of the bindings.
    #[arg(long, value_name = "PERCENT")]
    coverage: Option<f64>,
}

/// Arguments of `cargo xtask python wheel`.
#[derive(Debug, clap::Args)]
pub struct WheelArgs {
    /// The Python interpreter that runs maturin.
    #[arg(long, default_value = default_python())]
    python: String,
    /// The output directory.
    #[arg(long, default_value = "target/wheels")]
    out: PathBuf,
    /// The glibc of a manylinux wheel, for example `2_28`. Linux only.
    #[arg(long)]
    manylinux: Option<String>,
    /// A Rust target triple, for example `universal2-apple-darwin`.
    #[arg(long)]
    target: Option<String>,
    /// Build the source distribution too.
    #[arg(long)]
    sdist: bool,
}

/// Arguments of `cargo xtask python publish`.
#[derive(Debug, clap::Args)]
pub struct PublishArgs {
    /// The directory with the wheels and the sdist. Each file must have
    /// the version of the crate.
    #[arg(long, conflicts_with = "run")]
    dir: Option<PathBuf>,
    /// A CI run id. The command downloads its `wheels-*` artifacts with
    /// `gh` into `target/wheels/run-<id>`.
    #[arg(long)]
    run: Option<String>,
    /// The package index: a section of `~/.pypirc`, for example
    /// `testpypi`.
    #[arg(long, default_value = "pypi")]
    repository: String,
    /// Upload. Without it, the command prints the plan only.
    #[arg(long)]
    execute: bool,
}

/// The interpreter name of this platform.
const fn default_python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

/// Runs one `cargo xtask python` command.
///
/// # Errors
///
/// The error of the step that fails.
pub fn run(root: &Path, command: Command) -> Result<()> {
    match command {
        Command::Test(args) => test(root, &args),
        Command::Wheel(args) => wheel(root, &args),
        Command::Publish(args) => publish(root, &args),
        Command::Quickstart(args) => {
            crate::python_quickstart::run(root, &args.python, args.wheels.as_deref())
        }
    }
}

/// The interpreter inside the virtual environment at `venv`.
pub fn venv_python(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv.join("Scripts").join("python.exe")
    } else {
        venv.join("bin").join("python")
    }
}

/// The directory name of a virtual environment: the purpose and the
/// interpreter, so that another `--python` gets its own environment.
pub fn venv_name(purpose: &str, python: &str) -> String {
    let exe = Path::new(python)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(python);
    let clean: String = exe
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{purpose}-{clean}")
}

/// Runs `cmd` inside the virtual environment of the interpreter `py`:
/// `VIRTUAL_ENV` names it, and its scripts come first on `PATH`. maturin
/// finds the interpreter and zig there.
fn in_venv(cmd: sh::CommandBuilder, py: &Path) -> Result<sh::CommandBuilder> {
    let bin = py.parent().context("the interpreter has no directory")?;
    let root = bin
        .parent()
        .context("the virtual environment has no root")?;
    let mut paths = vec![bin.to_path_buf()];
    if let Some(old) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&old));
    }
    let path = std::env::join_paths(paths).context("PATH")?;
    Ok(cmd.env("VIRTUAL_ENV", root).env("PATH", path))
}

/// Makes or reuses the virtual environment `name` under `target/python`,
/// with `packages` installed. Returns its interpreter.
///
/// The CI cache restores `target`, and a restored environment can miss
/// files: the interpreter, or the `METADATA` of a `.dist-info`. pip then
/// fails on the `.dist-info` it cannot read. So an environment with no
/// interpreter is removed before it is made, and when an install into a
/// reused environment fails, the environment is made again once.
fn venv(root: &Path, python: &str, name: &str, packages: &[&str]) -> Result<PathBuf> {
    let dir = root
        .join("target")
        .join("python")
        .join(venv_name(name, python));
    let py = venv_python(&dir);
    let reused = py.is_file();
    if !reused {
        if dir.exists() {
            std::fs::remove_dir_all(&dir).with_context(|| format!("remove {}", dir.display()))?;
        }
        make_venv(python, &dir)?;
    }
    match pip_install(&py, packages) {
        Err(err) if reused => {
            eprintln!(
                "the reused environment {} failed ({err:#}); making it again",
                dir.display()
            );
            std::fs::remove_dir_all(&dir).with_context(|| format!("remove {}", dir.display()))?;
            make_venv(python, &dir)?;
            pip_install(&py, packages)?;
        }
        other => other?,
    }
    Ok(py)
}

/// Makes a virtual environment at `dir` with the interpreter `python`.
fn make_venv(python: &str, dir: &Path) -> Result<()> {
    sh::cmd(python)
        .args(["-m", "venv"])
        .arg(dir)
        .echo()
        .run()
        .with_context(|| format!("make the virtual environment with {python}"))
}

/// Installs `packages` with the pip of `py`.
fn pip_install(py: &Path, packages: &[&str]) -> Result<()> {
    sh::cmd(py)
        .args([
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
        ])
        .args(packages)
        .echo()
        .run()?;
    Ok(())
}

fn test(root: &Path, args: &TestArgs) -> Result<()> {
    let crate_dir = root.join(CRATE_DIR);
    let (name, packages): (&str, &[&str]) = if args.wheels.is_some() {
        ("wheel-test", &[PYTEST])
    } else {
        ("dev", &[MATURIN, PYTEST])
    };
    let py = venv(root, &args.python, name, packages)?;
    if let Some(dir) = &args.wheels {
        // pip picks the wheel of this platform and Python from the
        // directory, and refuses when none fits.
        sh::cmd(&py)
            .args([
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
            ])
            .args(["--force-reinstall", "--no-index", "--find-links"])
            .arg(root.join(dir))
            .arg("san-mateo")
            .echo()
            .run()?;
    } else {
        if args.coverage.is_some() {
            cargo_llvm_cov(root, &["clean", "--workspace"], &[])?;
        }
        let cov = coverage_env(root, args.coverage.is_some())?;
        in_venv(with_env(sh::cmd(&py), &cov), &py)?
            .args(["-m", "maturin", "develop", "--quiet"])
            .dir(&crate_dir)
            .echo()
            .run()?;
        // `-p no:cacheprovider` keeps the source tree clean. The tests
        // import the installed package, never the source directory.
        with_env(sh::cmd(&py), &cov)
            .args(["-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"])
            .dir(&crate_dir)
            .echo()
            .run()?;
        if let Some(floor) = args.coverage {
            let json = cargo_llvm_cov(root, &["report", "--json", "--summary-only"], &cov)?;
            let (covered, count) = binding_lines(&json)?;
            let percent = percent(covered, count);
            println!("san-mateo-python: {covered} of {count} lines ({percent:.1}%)");
            if percent < floor {
                bail!("the Python tests cover {percent:.1}% of the bindings, under {floor}%");
            }
        }
        return Ok(());
    }
    sh::cmd(&py)
        .args(["-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"])
        .dir(&crate_dir)
        .echo()
        .run()
}

/// Adds each variable of `vars` to `cmd`.
fn with_env(cmd: sh::CommandBuilder, vars: &[(String, String)]) -> sh::CommandBuilder {
    vars.iter().fold(cmd, |c, (k, v)| c.env(k, v))
}

/// Runs `cargo llvm-cov` with `args` and returns its output.
fn cargo_llvm_cov(root: &Path, args: &[&str], vars: &[(String, String)]) -> Result<String> {
    with_env(sh::cargo(), vars)
        .arg("llvm-cov")
        .args(args)
        .dir(root)
        .quiet()
        .output()
        .context("cargo llvm-cov: install it with `cargo install cargo-llvm-cov`")
}

/// The variables of an instrumented build, from `cargo llvm-cov
/// show-env`. None when `on` is false.
fn coverage_env(root: &Path, on: bool) -> Result<Vec<(String, String)>> {
    if !on {
        return Ok(Vec::new());
    }
    Ok(parse_show_env(&cargo_llvm_cov(root, &["show-env"], &[])?))
}

/// Parses the `KEY=VALUE` lines of `cargo llvm-cov show-env`. A value can
/// be in single quotes.
pub fn parse_show_env(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .map(|(k, v)| {
            let v = v
                .strip_prefix('\'')
                .and_then(|v| v.strip_suffix('\''))
                .unwrap_or(v);
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

/// Sums the covered and the total lines of the files of the bindings in a
/// `cargo llvm-cov report --json` export.
///
/// # Errors
///
/// When the export has no file of the bindings.
pub fn binding_lines(json: &str) -> Result<(u64, u64)> {
    let doc: smop::serde_json::Value = smop::serde_json::from_str(json)?;
    let marker = format!("{CRATE_DIR}/src/");
    let mut covered = 0;
    let mut count = 0;
    let mut found = false;
    for data in doc["data"].as_array().context("no data in the export")? {
        for file in data["files"].as_array().context("no files in the export")? {
            let name = file["filename"]
                .as_str()
                .unwrap_or_default()
                .replace('\\', "/");
            if name.contains(&marker) {
                found = true;
                covered += file["summary"]["lines"]["covered"].as_u64().unwrap_or(0);
                count += file["summary"]["lines"]["count"].as_u64().unwrap_or(0);
            }
        }
    }
    if !found {
        bail!("the coverage export has no file of {CRATE_DIR}");
    }
    Ok((covered, count))
}

/// `covered` of `count` in percent. No lines count as full.
#[allow(clippy::cast_precision_loss, reason = "line counts are far below 2^52")]
pub fn percent(covered: u64, count: u64) -> f64 {
    if count == 0 {
        100.0
    } else {
        covered as f64 * 100.0 / count as f64
    }
}

/// The arguments of `maturin build` for `args`.
pub fn build_args(args: &WheelArgs, out: &Path) -> Vec<String> {
    let mut v: Vec<String> = ["-m", "maturin", "build", "--release", "--locked", "--out"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    v.push(out.display().to_string());
    if let Some(glibc) = &args.manylinux {
        v.extend(["--zig".to_owned(), "--compatibility".to_owned()]);
        v.push(format!("manylinux_{glibc}"));
    }
    if let Some(target) = &args.target {
        v.extend(["--target".to_owned(), target.clone()]);
    }
    v
}

fn wheel(root: &Path, args: &WheelArgs) -> Result<()> {
    if args.manylinux.is_some() && !cfg!(target_os = "linux") {
        bail!("--manylinux is for Linux only");
    }
    let packages: &[&str] = if args.manylinux.is_some() {
        &[MATURIN, ZIG]
    } else {
        &[MATURIN]
    };
    let py = venv(root, &args.python, "build", packages)?;
    let out = root.join(&args.out);
    in_venv(sh::cmd(&py), &py)?
        .args(build_args(args, &out))
        .dir(root.join(CRATE_DIR))
        .echo()
        .run()?;
    // `maturin build --sdist` builds the wheel from the sdist, where the
    // workspace lock file does not fit. So the sdist is a step of its own.
    if args.sdist {
        in_venv(sh::cmd(&py), &py)?
            .args(["-m", "maturin", "sdist", "--out"])
            .arg(&out)
            .dir(root.join(CRATE_DIR))
            .echo()
            .run()?;
    }
    Ok(())
}

/// The version of the bindings crate, from `cargo metadata`.
fn crate_version(root: &Path) -> Result<String> {
    let json = sh::cargo()
        .args(["metadata", "--no-deps", "--format-version", "1", "--locked"])
        .dir(root)
        .quiet()
        .output()?;
    let doc: smop::serde_json::Value = smop::serde_json::from_str(&json)?;
    doc["packages"]
        .as_array()
        .context("cargo metadata has no packages")?
        .iter()
        .find(|p| p["name"] == "san-mateo-python")
        .and_then(|p| p["version"].as_str())
        .map(str::to_owned)
        .context("cargo metadata has no san-mateo-python")
}

/// Checks the file names of a release: each one is a wheel or the sdist
/// of `version`, there is at least one wheel, and exactly one sdist.
/// Returns the names in order.
///
/// # Errors
///
/// A message that names the first file that does not fit.
pub fn check_dist(names: &[String], version: &str) -> Result<Vec<String>> {
    let wheel_prefix = format!("{DIST_NAME}-{version}-");
    let sdist = format!("{DIST_NAME}-{version}.tar.gz");
    let mut wheels = 0;
    let mut sdists = 0;
    for name in names {
        let is_wheel = Path::new(name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("whl"));
        if name.starts_with(&wheel_prefix) && is_wheel {
            if !name.contains("-abi3-") {
                bail!("{name}: a wheel must be abi3");
            }
            wheels += 1;
        } else if *name == sdist {
            sdists += 1;
        } else {
            bail!("{name}: not a file of {DIST_NAME} {version}");
        }
    }
    if wheels == 0 {
        bail!("no wheel of {DIST_NAME} {version}");
    }
    if sdists != 1 {
        bail!("need exactly one sdist {sdist}, found {sdists}");
    }
    let mut sorted = names.to_vec();
    sorted.sort();
    Ok(sorted)
}

/// The files of the release directory, from each subdirectory too (`gh run
/// download` makes one directory for each artifact).
fn dist_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(dist_files(&path)?);
        } else {
            files.push(path);
        }
    }
    Ok(files)
}

fn publish(root: &Path, args: &PublishArgs) -> Result<()> {
    crate::release::refuse_in_ci(|k| std::env::var(k).ok())?;
    let dir = match (&args.dir, &args.run) {
        (Some(dir), None) => root.join(dir),
        (None, Some(run)) => {
            let dir = root
                .join("target")
                .join("wheels")
                .join(format!("run-{run}"));
            if !dir.is_dir() {
                sh::cmd("gh")
                    .args(["run", "download", run, "--pattern", "wheels-*", "--dir"])
                    .arg(&dir)
                    .dir(root)
                    .echo()
                    .run()?;
            }
            dir
        }
        _ => bail!("give --dir or --run"),
    };
    let version = crate_version(root)?;
    let files = dist_files(&dir)?;
    let names: Vec<String> = files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect();
    let names = check_dist(&names, &version)?;
    println!("san-mateo {version} to {}:", args.repository);
    for name in &names {
        println!("  {name}");
    }
    if !args.execute {
        println!("plan only: add --execute to upload");
        return Ok(());
    }
    let py = venv(root, default_python(), "build", &[MATURIN])?;
    // maturin reads the token from MATURIN_PYPI_TOKEN, `~/.pypirc` or a
    // prompt. `--skip-existing` lets a second run go on after a failure.
    sh::cmd(&py)
        .args(["-m", "maturin", "upload", "--skip-existing", "--repository"])
        .arg(&args.repository)
        .args(&files)
        .echo()
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_release_has_abi3_wheels_and_one_sdist() {
        let ok = names(&[
            "san_mateo-0.3.0.tar.gz",
            "san_mateo-0.3.0-cp310-abi3-manylinux_2_28_x86_64.whl",
            "san_mateo-0.3.0-cp310-abi3-win_amd64.whl",
        ]);
        let sorted = check_dist(&ok, "0.3.0").unwrap();
        assert_eq!(sorted.len(), 3);
        assert_eq!(
            sorted[0],
            "san_mateo-0.3.0-cp310-abi3-manylinux_2_28_x86_64.whl"
        );
    }

    #[test]
    fn a_release_refuses_another_version_and_a_missing_part() {
        let other = names(&[
            "san_mateo-0.3.0.tar.gz",
            "san_mateo-0.2.0-cp310-abi3-win_amd64.whl",
        ]);
        assert!(check_dist(&other, "0.3.0").is_err());
        let no_sdist = names(&["san_mateo-0.3.0-cp310-abi3-win_amd64.whl"]);
        assert!(check_dist(&no_sdist, "0.3.0").is_err());
        let no_wheel = names(&["san_mateo-0.3.0.tar.gz"]);
        assert!(check_dist(&no_wheel, "0.3.0").is_err());
        let not_abi3 = names(&[
            "san_mateo-0.3.0.tar.gz",
            "san_mateo-0.3.0-cp313-cp313-win_amd64.whl",
        ]);
        assert!(check_dist(&not_abi3, "0.3.0").is_err());
    }

    #[test]
    fn a_manylinux_wheel_links_with_zig() {
        let args = WheelArgs {
            python: "python3".to_owned(),
            out: PathBuf::from("target/wheels"),
            manylinux: Some("2_28".to_owned()),
            target: None,
            sdist: true,
        };
        let v = build_args(&args, Path::new("/w"));
        assert!(
            v.windows(2)
                .any(|w| w == ["--compatibility", "manylinux_2_28"])
        );
        assert!(v.contains(&"--zig".to_owned()));
        assert!(v.contains(&"--locked".to_owned()));
        assert!(!v.contains(&"--sdist".to_owned()));
    }

    #[test]
    fn show_env_lines_become_variables() {
        let vars = parse_show_env(
            "LLVM_PROFILE_FILE='/t/sm-%p.profraw'\nRUSTC_WRAPPER=/bin/w\ninfo: a note\n",
        );
        assert_eq!(
            vars,
            vec![
                (
                    "LLVM_PROFILE_FILE".to_owned(),
                    "/t/sm-%p.profraw".to_owned()
                ),
                ("RUSTC_WRAPPER".to_owned(), "/bin/w".to_owned()),
            ]
        );
    }

    #[test]
    fn only_the_files_of_the_bindings_count() {
        let json = r#"{"data":[{"files":[
            {"filename":"/r/crates/san-mateo-python/src/lib.rs","summary":{"lines":{"count":10,"covered":9}}},
            {"filename":"/r/crates/san-mateo/src/lib.rs","summary":{"lines":{"count":100,"covered":1}}}
        ]}]}"#;
        assert_eq!(binding_lines(json).unwrap(), (9, 10));
        assert!((percent(9, 10) - 90.0).abs() < f64::EPSILON);
        assert!((percent(0, 0) - 100.0).abs() < f64::EPSILON);
        assert!(binding_lines(r#"{"data":[{"files":[]}]}"#).is_err());
    }

    #[test]
    fn each_interpreter_gets_its_own_venv() {
        assert_eq!(venv_name("dev", "python3"), "dev-python3");
        assert_eq!(venv_name("dev", "/usr/bin/python3.11"), "dev-python3.11");
        assert_eq!(venv_name("dev", "C:/Py/python.exe"), "dev-python.exe");
    }

    #[test]
    fn the_venv_interpreter_is_inside_the_venv() {
        let py = venv_python(Path::new("v"));
        assert!(py.starts_with("v"));
    }

    #[test]
    fn the_pins_match_the_build_system() {
        let pyproject =
            fs::read_string(crate::repo_root().join(CRATE_DIR).join("pyproject.toml")).unwrap();
        assert!(pyproject.contains("maturin>=1.9,<2"));
        let pinned = MATURIN.trim_start_matches("maturin==");
        assert!(pinned.starts_with("1."), "{pinned}");
    }

    #[test]
    fn ci_builds_and_tests_wheels_but_never_publishes() {
        let ci = fs::read_string(crate::repo_root().join(".github/workflows/ci.yml")).unwrap();
        assert!(ci.contains("cargo xtask python wheel"));
        assert!(ci.contains("cargo xtask python test"));
        assert!(!ci.contains("xtask python publish"));
    }
}
