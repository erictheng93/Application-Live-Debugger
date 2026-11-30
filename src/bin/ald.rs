use application_live_debugger::{
    protocol::{Command, SessionId, call},
    request::Inspect,
};
use std::{
    env,
    io::{self, Read},
    process::ExitCode,
};

async fn run() -> Result<(), String> {
    let usage = "usage: ald register APPLICATION | resolve | inspect | status SESSION | cancel SESSION (resolve and inspect read JSON from stdin)";
    let mut args = env::args().skip(1);
    let op = args.next().ok_or(usage)?;
    let command = match op.as_str() {
        "register" => Command::Register {
            application_id: args.next().ok_or(usage)?,
        },
        "inspect" | "resolve" => {
            let mut bytes = Vec::new();
            io::stdin()
                .take(4097)
                .read_to_end(&mut bytes)
                .map_err(|_| "invalid_request")?;
            if bytes.len() > 4096 {
                return Err("invalid_request".into());
            }
            let input: Inspect = serde_json::from_slice(&bytes).map_err(|_| "invalid_request")?;
            if op == "inspect" {
                Command::Inspect(input)
            } else {
                Command::Resolve(input)
            }
        }
        "status" | "cancel" => {
            let id = SessionId {
                session_id: args.next().and_then(|x| x.parse().ok()).ok_or(usage)?,
            };
            if op == "status" {
                Command::Status(id)
            } else {
                Command::Cancel(id)
            }
        }
        _ => return Err(usage.into()),
    };
    if args.next().is_some() {
        return Err(usage.into());
    }
    println!("{}", call(command).await?);
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
