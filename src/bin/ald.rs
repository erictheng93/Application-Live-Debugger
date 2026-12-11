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
    let usage = "usage: ald probes | fields | register APPLICATION | builtin APPLICATION http|sql|sync|future|future_terminal | resolve | inspect | status SESSION | cancel SESSION (resolve and inspect read JSON from stdin)";
    let mut args = env::args().skip(1);
    let op = args.next().ok_or(usage)?;
    let command = match op.as_str() {
        "probes" if args.next().is_none() => {
            println!("{}", application_live_debugger::builtin::Builtin::catalog());
            return Ok(());
        }
        "fields" => Command::ListApprovedFields,
        "builtin" => {
            let application_id = args.next().ok_or(usage)?;
            let probe =
                serde_json::from_value(serde_json::Value::String(args.next().ok_or(usage)?))
                    .map_err(|_| usage)?;
            Command::Builtin(application_live_debugger::builtin::Activation {
                application_id,
                adapter_version: application_live_debugger::builtin::VERSION,
                probe,
            })
        }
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
