mod cli;
mod discovery;
mod model;
mod render;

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

    let options = cli::parse(&args)?;
    if options.help {
        print!("{}", cli::help_text());
        return Ok(0);
    }

    let report = discovery::inspect(options.interface.as_deref())?;

    if options.json {
        let output = serde_json::to_string_pretty(&report)
            .map_err(|error| format!("could not serialize report: {error}"))?;
        println!("{output}");
    } else {
        render::print_report(&report);
    }

    Ok(0)
}
