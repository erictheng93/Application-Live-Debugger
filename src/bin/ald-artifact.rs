//! Offline tool for generating the artifact identity in a host approval.
use application_live_debugger::artifact::{Artifact, BuildEvidence, MAX_ELF_BYTES};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{env, fs::OpenOptions, io::Read, process::ExitCode};

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let usage = "usage: ald-artifact ELF [FUNCTION VARIABLE [LINE]] | ald-artifact --identity ELF";
    let path = args.next().ok_or(usage)?;
    let identity_only = path == "--identity";
    let path = if identity_only {
        args.next().ok_or(usage)?
    } else {
        path
    };
    let lookup = match (args.next(), args.next(), args.next(), args.next()) {
        (None, None, None, None) => None,
        (Some(f), Some(v), line, None) if !identity_only => {
            let line = line
                .map(|n| {
                    n.to_str()
                        .and_then(|n| n.parse::<u32>().ok())
                        .filter(|n| *n > 0)
                        .ok_or(usage)
                })
                .transpose()?;
            Some((
                f.into_string().map_err(|_| usage)?,
                v.into_string().map_err(|_| usage)?,
                line,
            ))
        }
        _ => return Err(usage),
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = options.open(&path).map_err(|_| "open_failed")?;
    let meta = file.metadata().map_err(|_| "read_failed")?;
    if !meta.is_file() {
        return Err("regular_file_required");
    }
    if meta.len() > MAX_ELF_BYTES as u64 {
        return Err("artifact_too_large");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_ELF_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    let evidence = if lookup.is_some() {
        let mut sidecar = path;
        sidecar.push(".ald-build.json");
        match options.open(sidecar) {
            Ok(file) => {
                if !file
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= 4096)
                {
                    return Err("invalid_build_evidence");
                }
                let mut data = Vec::new();
                file.take(4097)
                    .read_to_end(&mut data)
                    .map_err(|_| "read_failed")?;
                if data.len() > 4096 {
                    return Err("invalid_build_evidence");
                }
                Some(data)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err("open_failed"),
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    application_live_debugger::parser_guard::confine_offline()?;
    if identity_only {
        println!(
            "{}",
            serde_json::to_string(&Artifact::identity(&bytes)?).map_err(|_| "encode_failed")?
        );
        return Ok(());
    }
    let image = Artifact::parse(&bytes)?;
    let output = match lookup {
        None => serde_json::to_string(&image.id),
        Some((function, variable, line)) => {
            let evidence: Option<BuildEvidence> = evidence
                .as_deref()
                .map(serde_json::from_slice)
                .transpose()
                .map_err(|_| "invalid_build_evidence")?;
            serde_json::to_string(&image.resolve_scalar(
                &function,
                &variable,
                line,
                evidence.as_ref(),
            )?)
        }
    };
    println!("{}", output.map_err(|_| "encode_failed")?);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}
