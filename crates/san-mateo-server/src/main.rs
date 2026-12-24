//! The `san-mateo` binary. See the crate docs of `san_mateo_server` for the
//! environment variables. `san-mateo plan` writes the plan of the
//! `SAN_MATEO_CONFIG` integrations and exits. `san-mateo catalog-diff
//! <file>...` writes what a new catalog changes and exits. `san-mateo keys`
//! and `san-mateo reseal` are the commands of an encryption key rotation.

use san_mateo_server::KeyCommand;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    san_mateo_server::init_tracing();
    let command = std::env::args().nth(1);
    let key_command = match command.as_deref() {
        Some("keys") => Some(KeyCommand::Keys),
        Some("reseal") => Some(KeyCommand::Reseal),
        _ => None,
    };
    if let Some(command) = key_command {
        let code = san_mateo_server::key_command_exit_code(
            command,
            |k| std::env::var(k).ok(),
            &mut std::io::stdout(),
        )
        .await;
        return std::process::ExitCode::from(code);
    }
    if command.as_deref() == Some("plan") {
        let code =
            san_mateo_server::plan_exit_code(|k| std::env::var(k).ok(), &mut std::io::stdout())
                .await;
        return std::process::ExitCode::from(code);
    }
    if std::env::args().nth(1).as_deref() == Some("catalog-diff") {
        let files: Vec<String> = std::env::args().skip(2).collect();
        let code = san_mateo_server::catalog_diff_exit_code(
            |k| std::env::var(k).ok(),
            &files,
            &mut std::io::stdout(),
        )
        .await;
        return std::process::ExitCode::from(code);
    }
    let code = san_mateo_server::main_exit_code(
        |k| std::env::var(k).ok(),
        san_mateo_server::shutdown_signal(),
    )
    .await;
    std::process::ExitCode::from(code)
}
