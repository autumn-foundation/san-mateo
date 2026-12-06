//! `cargo xtask smoke-autumn-app`: boot the real `autumn_app` example and
//! check it over HTTP.
//!
//! The check runs the app in the dev and prod profiles. Each run checks the
//! routes, the connect page and the health report. Then SIGTERM must stop
//! the app with exit code 0. A last run with no encryption key must fail at
//! boot and name the missing variable. No run may write a secret to its
//! log. Each failure message masks the secrets of the run.

use std::fs::File;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use smop::prelude::*;
use smop::serde_json::Value;

use crate::http1;

/// The manifest directory of the example, from the repository root.
const APP_DIR: &str = "crates/autumn-plugin-san-mateo/examples/autumn_app";

/// The pause between two checks of a condition.
const POLL: Duration = Duration::from_millis(100);

/// The longest wait for the health route after a start.
const BOOT_LIMIT: Duration = Duration::from_secs(60);

/// The longest wait for the exit after SIGTERM.
const STOP_LIMIT: Duration = Duration::from_secs(15);

/// The longest wait for the failed boot of a run with no key.
const FAIL_LIMIT: Duration = Duration::from_secs(30);

/// The time limit of one request.
const REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// The random secrets of one check.
pub struct Secrets {
    /// The encryption key: 32 random bytes in base64.
    pub key: String,
    /// The secret key of the dev environment.
    pub secret: String,
    /// The signing secret of the prod profile.
    pub signing: String,
}

impl Secrets {
    /// Makes new random secrets.
    pub fn random() -> Self {
        Self {
            key: base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 32]>()),
            secret: format!("sk_example_{}", hex::encode(rand::random::<[u8; 16]>())),
            signing: hex::encode(rand::random::<[u8; 32]>()),
        }
    }

    /// Returns `text` with each secret replaced by `***`.
    pub fn mask(&self, text: &str) -> String {
        [&self.key, &self.secret, &self.signing]
            .iter()
            .fold(text.to_string(), |acc, s| acc.replace(s.as_str(), "***"))
    }

    /// True when `text` holds a secret.
    pub fn leak_in(&self, text: &str) -> bool {
        [&self.key, &self.secret, &self.signing]
            .iter()
            .any(|s| text.contains(s.as_str()))
    }
}

/// One running app. Drop kills it.
struct App {
    child: Child,
    base: String,
}

impl Drop for App {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // The run has failed already. A kill error changes nothing.
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }
}

/// The state of one smoke check.
struct Smoke {
    bin: PathBuf,
    app_dir: PathBuf,
    log: PathBuf,
    secrets: Secrets,
}

/// Returns a port that is free now. Another process can take it before
/// the app binds it, so [`Smoke::boot`] tries again.
fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Reads `target_directory` from the output of `cargo metadata`.
pub fn target_directory(metadata: &str) -> Result<PathBuf> {
    let doc: Value = smop::serde_json::from_str(metadata).context("cargo metadata")?;
    doc["target_directory"]
        .as_str()
        .map(PathBuf::from)
        .context("cargo metadata has no target_directory")
}

/// Reads `data.connect_link` from a connect session reply.
pub fn connect_link(body: &str) -> Result<String> {
    let doc: Value = smop::serde_json::from_str(body).context("connect session reply")?;
    doc["data"]["connect_link"]
        .as_str()
        .map(str::to_string)
        .context("the reply has no data.connect_link")
}

/// Waits until `done` is true, or until `limit` passes. Returns the last
/// value of `done`.
fn poll(limit: Duration, mut done: impl FnMut() -> Result<bool>) -> Result<bool> {
    let end = Instant::now() + limit;
    loop {
        if done()? {
            return Ok(true);
        }
        if Instant::now() >= end {
            return Ok(false);
        }
        thread::sleep(POLL);
    }
}

impl Smoke {
    /// A failure. The message and the app log are masked.
    fn fail(&self, message: &str) -> smop::anyhow::Error {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        anyhow!(
            "{}\n--- app log ---\n{}",
            self.secrets.mask(message),
            self.secrets.mask(&log)
        )
    }

    /// Starts the app in `profile` with a clean environment.
    fn start(&self, profile: &str, extra: &[(&str, &str)]) -> Result<App> {
        let port = free_port()?;
        let base = format!("http://127.0.0.1:{port}");
        let log = File::create(&self.log)?;
        let mut command = Command::new(&self.bin);
        command.env_clear();
        for name in ["PATH", "HOME"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env("AUTUMN_ENV", profile)
            .env("AUTUMN_MANIFEST_DIR", &self.app_dir)
            .env("AUTUMN_SERVER__PORT", port.to_string())
            .env("AUTUMN_SERVER__PRESTOP_GRACE_SECS", "0")
            .env("AUTUMN_SAN_MATEO__SERVER_URL", &base)
            .env("SAN_MATEO_DEV_SECRET_KEY", &self.secrets.secret)
            .envs(extra.iter().copied())
            .stdin(Stdio::null())
            .stderr(log.try_clone()?)
            .stdout(log);
        let child = command
            .spawn()
            .with_context(|| format!("starting {}", self.bin.display()))?;
        Ok(App { child, base })
    }

    /// Waits for the health route. Gives false when the app stops.
    fn healthy(&self, app: &mut App) -> Result<bool> {
        let url = format!("{}/san-mateo/health", app.base);
        let mut stopped = false;
        let up = poll(BOOT_LIMIT, || {
            if app.child.try_wait()?.is_some() {
                stopped = true;
                return Ok(true);
            }
            Ok(http1::send("GET", &url, &[], None, Duration::from_secs(2))
                .is_ok_and(|res| res.status == 200))
        })?;
        if stopped {
            return Ok(false);
        }
        if !up {
            return Err(self.fail("no health reply in 60 s"));
        }
        Ok(true)
    }

    /// Starts the app and waits for health. Tries up to 3 ports.
    fn boot(&self, profile: &str, extra: &[(&str, &str)]) -> Result<App> {
        for _ in 0..3 {
            let mut app = self.start(profile, extra)?;
            if self.healthy(&mut app)? {
                return Ok(app);
            }
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            if !log.contains("Address already in use") {
                return Err(self.fail("the app stopped at boot"));
            }
        }
        Err(self.fail("no free port in 3 tries"))
    }

    /// Sends one request and checks the status. Gives the body. The
    /// message shows only the URL, because the headers hold the secret.
    fn expect(
        &self,
        want: u16,
        method: &str,
        url: &str,
        headers: &[String],
        body: Option<&str>,
    ) -> Result<String> {
        let res = http1::send(method, url, headers, body, REQUEST_LIMIT)
            .map_err(|err| self.fail(&format!("request error for {url}: {err:#}")))?;
        if res.status != want {
            return Err(self.fail(&format!(
                "want {want}, got {} for {url}: {}",
                res.status, res.body
            )));
        }
        Ok(res.body)
    }

    /// Fails unless `body` contains `needle`.
    fn contains(&self, body: &str, needle: &str, message: &str) -> Result<()> {
        if body.contains(needle) {
            Ok(())
        } else {
            Err(self.fail(message))
        }
    }

    /// Waits for the app to stop by itself. Gives its status.
    fn wait_exit(app: &mut App, limit: Duration) -> Result<Option<ExitStatus>> {
        let mut status = None;
        poll(limit, || {
            status = app.child.try_wait()?;
            Ok(status.is_some())
        })?;
        Ok(status)
    }

    /// Sends SIGTERM and wants exit code 0 within 15 s.
    fn stop_cleanly(&self, mut app: App) -> Result<()> {
        sh::cmd("kill")
            .args(["-TERM", &app.child.id().to_string()])
            .quiet()
            .run()
            .map_err(|_| self.fail("the app stopped before SIGTERM"))?;
        match Self::wait_exit(&mut app, STOP_LIMIT)? {
            None => Err(self.fail("no stop within 15 s of SIGTERM")),
            Some(status) if !status.success() => Err(self.fail(&format!("{status} after SIGTERM"))),
            Some(_) => Ok(()),
        }
    }

    fn no_secrets_in_log(&self) -> Result<()> {
        let log = std::fs::read_to_string(&self.log)?;
        if self.secrets.leak_in(&log) {
            return Err(self.fail("the log shows a secret"));
        }
        Ok(())
    }

    /// Boots the app in one profile and checks its routes.
    fn profile(&self, profile: &str) -> Result<()> {
        println!("autumn_app: profile {profile}");
        let app = self.boot(
            profile,
            &[
                ("SAN_MATEO_ENCRYPTION_KEY", &self.secrets.key),
                ("AUTUMN_SECURITY__SIGNING_SECRET", &self.secrets.signing),
                ("AUTUMN_SECURITY__TRUSTED_HOSTS__HOSTS", "127.0.0.1"),
            ],
        )?;
        let base = app.base.clone();
        let auth = format!("authorization: Bearer {}", self.secrets.secret);
        let accept_json = "accept: application/json".to_string();
        let json = "content-type: application/json".to_string();
        let providers = format!("{base}/san-mateo/providers/acme-crm");

        let body = self.expect(200, "GET", &format!("{base}/"), &[], None)?;
        self.contains(&body, "autumn_app", "GET / does not name the app")?;
        self.expect(
            401,
            "GET",
            &providers,
            std::slice::from_ref(&accept_json),
            None,
        )?;
        self.expect(200, "GET", &providers, std::slice::from_ref(&auth), None)?;
        self.expect(
            200,
            "POST",
            &format!("{base}/san-mateo/integrations"),
            &[auth.clone(), json.clone()],
            Some(r#"{"unique_key":"acme-crm","provider":"acme-crm"}"#),
        )?;
        let body = self.expect(
            201,
            "POST",
            &format!("{base}/san-mateo/connect/sessions"),
            &[auth, json],
            Some(r#"{"end_user":{"id":"u1"}}"#),
        )?;
        self.contains(
            &body,
            &format!("\"connect_link\":\"{base}/san-mateo/connect?"),
            "the connect link does not use the public URL",
        )?;
        let link = connect_link(&body).map_err(|err| self.fail(&format!("{err:#}")))?;
        let page = self.expect(200, "GET", &link, &[], None)?;
        self.contains(
            &page,
            "Acme CRM",
            "the connect page does not list the integration",
        )?;
        self.expect(
            404,
            "GET",
            &format!("{base}/contacts/no-such-connection"),
            &[accept_json],
            None,
        )?;
        if profile == "dev" {
            let body = self.expect(200, "GET", &format!("{base}/actuator/health"), &[], None)?;
            self.contains(&body, "san_mateo", "the health report has no san_mateo")?;
        }
        self.stop_cleanly(app)?;
        self.no_secrets_in_log()
    }

    /// A run with no encryption key must stop at boot and name the key.
    fn missing_key(&self) -> Result<()> {
        println!("autumn_app: a missing key stops the boot");
        let mut app = self.start("dev", &[])?;
        let status = Self::wait_exit(&mut app, FAIL_LIMIT)?
            .ok_or_else(|| self.fail("the app runs with no encryption key"))?;
        if status.success() {
            return Err(self.fail("exit code 0 with no encryption key"));
        }
        let log = std::fs::read_to_string(&self.log)?;
        self.contains(
            &log,
            "SAN_MATEO_ENCRYPTION_KEY",
            "the error does not name the variable",
        )?;
        self.no_secrets_in_log()
    }
}

/// Builds the example and runs every check.
pub fn run(root: &Path) -> Result<()> {
    sh::cargo()
        .args([
            "build",
            "--locked",
            "--quiet",
            "-p",
            "autumn-plugin-san-mateo",
            "--example",
            "autumn_app",
        ])
        .dir(root)
        .echo()
        .run()?;
    let metadata = sh::cargo()
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .dir(root)
        .quiet()
        .output()?;
    let work = fs::temp_dir()?;
    let smoke = Smoke {
        bin: target_directory(&metadata)?.join("debug/examples/autumn_app"),
        app_dir: root.join(APP_DIR),
        log: work.path().join("app.log"),
        secrets: Secrets::random(),
    };
    for profile in ["dev", "prod"] {
        smoke.profile(profile)?;
    }
    smoke.missing_key()?;
    println!("autumn_app: OK");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secrets_are_masked() {
        let secrets = Secrets::random();
        let text = format!(
            "a {} b {} c {}",
            secrets.key, secrets.secret, secrets.signing
        );
        assert!(secrets.leak_in(&text));
        let masked = secrets.mask(&text);
        assert_eq!(masked, "a *** b *** c ***");
        assert!(!secrets.leak_in(&masked));
    }

    #[test]
    fn the_secrets_have_the_formats_of_the_app() {
        let secrets = Secrets::random();
        let key = base64::engine::general_purpose::STANDARD
            .decode(&secrets.key)
            .unwrap();
        assert_eq!(key.len(), 32);
        assert!(secrets.secret.starts_with("sk_example_"));
        assert_eq!(secrets.secret.len(), "sk_example_".len() + 32);
        assert_eq!(secrets.signing.len(), 64);
        assert_ne!(Secrets::random().key, secrets.key);
    }

    #[test]
    fn metadata_and_links_parse() {
        assert_eq!(
            target_directory(r#"{"target_directory":"/t"}"#).unwrap(),
            PathBuf::from("/t")
        );
        assert!(target_directory("{}").is_err());
        let body = r#"{"data":{"connect_link":"http://127.0.0.1:1/c?x"}}"#;
        assert_eq!(connect_link(body).unwrap(), "http://127.0.0.1:1/c?x");
        assert!(connect_link(r#"{"data":{}}"#).is_err());
    }

    #[test]
    fn poll_stops_at_true_or_the_limit() {
        let mut n = 0;
        assert!(
            poll(Duration::from_secs(5), || {
                n += 1;
                Ok(n == 3)
            })
            .unwrap()
        );
        assert!(!poll(Duration::ZERO, || Ok(false)).unwrap());
    }

    #[test]
    fn the_app_dir_exists() {
        assert!(
            crate::repo_root()
                .join(APP_DIR)
                .join("autumn.toml")
                .is_file()
        );
    }
}
