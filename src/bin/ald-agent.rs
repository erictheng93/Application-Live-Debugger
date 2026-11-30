#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../agent/mod.rs"]
mod agent;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    use application_live_debugger::parser_guard;
    let mode = std::env::args_os().nth(1);
    if mode.as_deref() == Some(std::ffi::OsStr::new(parser_guard::WORKER_ARG)) {
        return parser_guard::worker();
    }
    if mode.as_deref() == Some(std::ffi::OsStr::new("--watchdog")) {
        return exit_status(agent::watchdog::monitor());
    }
    run()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::main]
async fn run() -> std::process::ExitCode {
    exit_status(agent::run().await)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn exit_status(result: Result<(), &'static str>) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    eprintln!("unsupported_target");
    std::process::exit(1);
}
