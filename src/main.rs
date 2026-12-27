mod cli;

use dex_inspector::{diagnose, explain_route, inspect};
use std::process;

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(message) => {
            eprintln!("error: {message}");
            process::exit(2);
        }
    }
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("dex-inspector {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }

    match cli::parse(&args)? {
        cli::CliCommand::Help => {
            print!("{}", cli::help_text());
        }
        cli::CliCommand::Inspect { json, interface } => {
            let report = inspect(interface.as_deref())?;
            if json {
                let output = serde_json::to_string_pretty(&report)
                    .map_err(|error| format!("could not serialize report: {error}"))?;
                println!("{output}");
            } else {
                cli::render::print_report(&report);
            }
        }
        cli::CliCommand::Diagnose { json } => {
            let report = inspect(None)?;
            let findings = diagnose(&report);
            if json {
                let output = serde_json::to_string_pretty(&findings)
                    .map_err(|error| format!("could not serialize findings: {error}"))?;
                println!("{output}");
            } else {
                cli::render::print_findings(&findings);
            }
        }
        cli::CliCommand::RouteExplain { destination, json } => {
            let result = explain_route(destination)?;
            if json {
                let output = serde_json::to_string_pretty(&result)
                    .map_err(|error| format!("could not serialize route result: {error}"))?;
                println!("{output}");
            } else {
                cli::render::print_route_explanation(&result);
            }
        }
    }

    Ok(0)
}
