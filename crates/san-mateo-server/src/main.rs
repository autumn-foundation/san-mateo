//! The `san-mateo` binary. See the crate docs of `san_mateo_server` for the
//! environment variables. `san-mateo plan` writes the plan of the
//! `SAN_MATEO_CONFIG` integrations and exits.

#[tokio::main]
async fn main() -> std::process::ExitCode {
    san_mateo_server::init_tracing();
    if std::env::args().nth(1).as_deref() == Some("plan") {
        let code =
            san_mateo_server::plan_exit_code(|k| std::env::var(k).ok(), &mut std::io::stdout())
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
