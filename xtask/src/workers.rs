//! `cargo xtask workers`: run the `workers` example in a real Durable
//! Object (ADR 0029).
//!
//! The command builds the example Worker with its `conformance` feature
//! and runs it under `wrangler dev`, which runs `workerd` on this machine.
//! It then does these checks:
//!
//! 1. `POST /__conformance` runs the full store conformance suite on the
//!    SQLite of the Durable Object.
//! 2. The API refuses a wrong secret key, and keeps an integration.
//! 3. A second start on the same state directory still has the
//!    integration. So the data is durable and the migration runs again
//!    without error.
//!
//! No log may hold a secret. The command needs `node`, `npx` and
//! `worker-build` (`cargo install worker-build --locked`).

use std::fs::File;
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use smop::prelude::*;

use crate::http1;
use crate::smoke::Secrets;

/// The example, from the repository root.
pub const EXAMPLE_DIR: &str = "examples/workers";

/// The pinned version of wrangler.
pub const WRANGLER: &str = "wrangler@4.172.1";

/// The pinned version of worker-build. It matches the `worker` crate.
pub const WORKER_BUILD: &str = "0.9.0";

/// The wrangler environment with the conformance route.
pub const ENV: &str = "conformance";

/// The longest wait for the first reply. It includes the release build.
const BOOT_LIMIT: Duration = Duration::from_secs(600);

/// The time limit of the conformance request.
const SUITE_LIMIT: Duration = Duration::from_secs(300);

/// The time limit of one API request.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

/// The pause between two boot checks.
const POLL: Duration = Duration::from_millis(500);

/// The arguments of `npx` for one `wrangler dev` run.
pub fn dev_args(port: u16, state: &Path, secrets: &Secrets) -> Vec<String> {
    [
        "--yes",
        WRANGLER,
        "dev",
        "--env",
        ENV,
        "--local",
        "--ip",
        "127.0.0.1",
        "--show-interactive-dev-session=false",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        "--port".to_owned(),
        port.to_string(),
        "--persist-to".to_owned(),
        state.display().to_string(),
        "--var".to_owned(),
        format!("SAN_MATEO_KEY:{}", secrets.key),
        "--var".to_owned(),
        format!("SAN_MATEO_SECRET_KEY:{}", secrets.secret),
        "--var".to_owned(),
        format!("SAN_MATEO_SERVER_URL:http://127.0.0.1:{port}"),
    ])
    .collect()
}

/// One `wrangler dev` process group. Drop stops the group, so no
/// `workerd` stays after a failure.
struct Dev {
    child: Child,
    base: String,
}

impl Drop for Dev {
    fn drop(&mut self) {
        // The group id is the id of the child. A kill error changes nothing.
        let group = format!("-{}", self.child.id());
        sh::cmd("kill")
            .args(["-TERM", "--", &group])
            .quiet()
            .run()
            .ok();
        self.child.wait().ok();
    }
}

/// The state of one check.
struct Check {
    dir: PathBuf,
    state: PathBuf,
    log: PathBuf,
    secrets: Secrets,
}

impl Check {
    /// A failure. The message and the log are masked.
    fn fail(&self, message: &str) -> smop::anyhow::Error {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        anyhow!(
            "{}\n--- wrangler log ---\n{}",
            self.secrets.mask(message),
            self.secrets.mask(&log)
        )
    }

    /// Starts `wrangler dev` and waits for its first reply.
    fn start(&self) -> Result<Dev> {
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let log = File::options().create(true).append(true).open(&self.log)?;
        let mut command = Command::new("npx");
        // Its own process group, so a stop also ends `workerd`.
        #[cfg(unix)]
        command.process_group(0);
        let child = command
            .args(dev_args(port, &self.state, &self.secrets))
            .current_dir(&self.dir)
            .env("WRANGLER_SEND_METRICS", "false")
            .env("CI", "true")
            .stdin(Stdio::null())
            .stderr(log.try_clone()?)
            .stdout(log)
            .spawn()
            .context("starting npx wrangler dev")?;
        let mut dev = Dev {
            child,
            base: format!("http://127.0.0.1:{port}"),
        };
        let url = format!("{}/health", dev.base);
        let end = Instant::now() + BOOT_LIMIT;
        loop {
            if let Some(status) = dev.child.try_wait()? {
                return Err(self.fail(&format!("wrangler dev stopped: {status}")));
            }
            if http1::send("GET", &url, &[], None, Duration::from_secs(5)).is_ok() {
                return Ok(dev);
            }
            if Instant::now() >= end {
                return Err(self.fail("no reply from wrangler dev in 600 s"));
            }
            thread::sleep(POLL);
        }
    }

    /// Sends one request and checks the status. Gives the body.
    fn expect(
        &self,
        want: u16,
        method: &str,
        url: &str,
        auth: Option<&str>,
        body: Option<&str>,
        limit: Duration,
    ) -> Result<String> {
        let mut headers = Vec::new();
        if let Some(key) = auth {
            headers.push(format!("Authorization: Bearer {key}"));
        }
        if body.is_some() {
            headers.push("Content-Type: application/json".to_owned());
        }
        let res = http1::send(method, url, &headers, body, limit)
            .map_err(|err| self.fail(&format!("request error for {url}: {err:#}")))?;
        if res.status != want {
            return Err(self.fail(&format!(
                "want {want}, got {} for {method} {url}: {}",
                res.status, res.body
            )));
        }
        Ok(res.body)
    }

    /// The first run: the suite, the auth check and one write.
    fn first(&self) -> Result<()> {
        let dev = self.start()?;
        let suite = self.expect(
            200,
            "POST",
            &format!("{}/__conformance", dev.base),
            None,
            None,
            SUITE_LIMIT,
        )?;
        if suite.trim() != "ok" {
            return Err(self.fail(&format!("the suite replied {suite}")));
        }
        println!("workers: the store conformance suite passes in a Durable Object");
        let list = format!("{}/integrations", dev.base);
        self.expect(401, "GET", &list, Some("sk_wrong"), None, REQUEST_LIMIT)?;
        let secret = Some(self.secrets.secret.as_str());
        self.expect(200, "POST", &list, secret, Some(INTEGRATION), REQUEST_LIMIT)?;
        Ok(())
    }

    /// The second run on the same state: the integration is still there.
    fn second(&self) -> Result<()> {
        let dev = self.start()?;
        let list = format!("{}/integrations", dev.base);
        let secret = Some(self.secrets.secret.as_str());
        let body = self.expect(200, "GET", &list, secret, None, REQUEST_LIMIT)?;
        if !body.contains("\"unique_key\":\"workers-check\"") {
            return Err(self.fail("the integration is gone after a restart"));
        }
        println!("workers: the data survives a restart");
        Ok(())
    }

    /// Fails when the log holds a secret.
    fn no_secrets_in_log(&self) -> Result<()> {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        if self.secrets.leak_in(&log) {
            return Err(anyhow!("the wrangler log holds a secret"));
        }
        Ok(())
    }
}

/// The integration of the check. The client secret goes in sealed.
const INTEGRATION: &str = r#"{"unique_key":"workers-check","provider":"github","credentials":{"type":"OAUTH2","client_id":"id","client_secret":"workers-check-secret"}}"#;

/// Fails with an install hint when `worker-build` is missing.
fn need_worker_build() -> Result<()> {
    sh::cmd("worker-build")
        .arg("--version")
        .quiet()
        .run()
        .with_context(|| {
            format!("worker-build is missing: cargo install worker-build --locked --version {WORKER_BUILD}")
        })
}

/// Installs the pinned `worker-build`, unless that version is on `PATH`.
pub fn install_worker_build() -> Result<()> {
    let installed = sh::cmd("worker-build")
        .arg("--version")
        .quiet()
        .output()
        .ok();
    if installed.is_some_and(|version| version.contains(WORKER_BUILD)) {
        println!("worker-build {WORKER_BUILD} is installed");
        return Ok(());
    }
    sh::cargo()
        .args([
            "install",
            "worker-build",
            "--locked",
            "--version",
            WORKER_BUILD,
        ])
        .echo()
        .run()
}

/// Checks the format of the `workers` example, a separate workspace.
pub fn fmt(root: &Path) -> Result<()> {
    sh::cargo()
        .args(["fmt", "--check", "--manifest-path"])
        .arg(Path::new(EXAMPLE_DIR).join("Cargo.toml"))
        .dir(root)
        .echo()
        .run()
}

/// Runs every check. The gate runs only on Unix: it stops `workerd`
/// through the process group of `wrangler dev`.
pub fn run(root: &Path) -> Result<()> {
    if cfg!(not(unix)) {
        bail!("cargo xtask workers runs only on Unix");
    }
    need_worker_build()?;
    let work = fs::temp_dir()?;
    let check = Check {
        dir: root.join(EXAMPLE_DIR),
        state: work.path().join("state"),
        log: work.path().join("wrangler.log"),
        secrets: Secrets::random(),
    };
    check.first()?;
    check.second()?;
    check.no_secrets_in_log()?;
    println!("workers: OK");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dev_run_is_local_and_uses_the_conformance_env() {
        let secrets = Secrets::random();
        let args = dev_args(8800, Path::new("/tmp/s"), &secrets);
        assert!(args.windows(2).any(|w| w == ["--env", ENV]));
        assert!(args.contains(&"--local".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--ip", "127.0.0.1"]));
        assert!(args.windows(2).any(|w| w == ["--persist-to", "/tmp/s"]));
        assert!(args.contains(&format!("SAN_MATEO_KEY:{}", secrets.key)));
        assert!(args.contains(&"SAN_MATEO_SERVER_URL:http://127.0.0.1:8800".to_owned()));
    }

    #[test]
    fn wrangler_is_pinned_to_one_version() {
        let (name, version) = WRANGLER.split_once('@').unwrap();
        assert_eq!(name, "wrangler");
        assert_eq!(version.split('.').count(), 3);
    }

    #[test]
    fn the_wrangler_config_has_the_conformance_env() {
        let config =
            std::fs::read_to_string(crate::repo_root().join(EXAMPLE_DIR).join("wrangler.toml"))
                .unwrap();
        assert!(config.contains(&format!("[env.{ENV}]")));
        assert!(config.contains("--features conformance"));
        assert!(config.contains("new_sqlite_classes"));
    }

    #[test]
    fn worker_build_matches_the_worker_crate() {
        let manifest =
            std::fs::read_to_string(crate::repo_root().join(EXAMPLE_DIR).join("Cargo.toml"))
                .unwrap();
        let minor = WORKER_BUILD.rsplit_once('.').unwrap().0;
        assert!(manifest.contains(&format!("worker = \"{minor}\"")));
    }
}
