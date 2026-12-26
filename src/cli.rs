#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub json: bool,
    pub interface: Option<String>,
    pub help: bool,
}

pub fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut index = 0;
    let mut inspect_seen = false;

    while index < args.len() {
        let arg = &args[index];

        match arg.as_str() {
            "inspect" => {
                if inspect_seen {
                    return Err("the inspect command may only be specified once".into());
                }
                inspect_seen = true;
            }
            "--json" | "-j" => options.json = true,
            "--interface" | "-i" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| format!("{arg} requires an interface name"))?;
                if value.trim().is_empty() || value.starts_with('-') {
                    return Err(format!("{arg} requires a non-empty interface name"));
                }
                options.interface = Some(value.clone());
            }
            "--help" | "-h" => options.help = true,
            value if value.starts_with("--interface=") => {
                let name = value.trim_start_matches("--interface=");
                if name.trim().is_empty() {
                    return Err("--interface requires a non-empty interface name".into());
                }
                options.interface = Some(name.to_owned());
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            value => return Err(format!("unknown command or argument: {value}")),
        }

        index += 1;
    }

    Ok(options)
}

pub fn help_text() -> &'static str {
    concat!(
        "DexInspector — read-only Linux network inspection\n\n",
        "USAGE:\n",
        "    dex-inspector [inspect] [OPTIONS]\n\n",
        "OPTIONS:\n",
        "    -i, --interface NAME   Show one interface and its routes\n",
        "    -j, --json             Print the versioned JSON report\n",
        "    -h, --help             Print this help text\n",
        "    -V, --version          Print the application version\n\n",
        "The inspect command is the default. This release never changes network state.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{parse, Options};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn parses_json_and_interface_options() {
        let parsed = parse(&args(&["inspect", "--json", "--interface", "wlan0"])).unwrap();
        assert_eq!(
            parsed,
            Options {
                json: true,
                interface: Some("wlan0".into()),
                help: false,
            }
        );
    }

    #[test]
    fn accepts_interface_equals_form() {
        let parsed = parse(&args(&["--interface=enp4s0"])).unwrap();
        assert_eq!(parsed.interface.as_deref(), Some("enp4s0"));
    }

    #[test]
    fn rejects_missing_interface_value() {
        assert!(parse(&args(&["--interface"])).is_err());
    }

    #[test]
    fn rejects_unknown_options() {
        assert!(parse(&args(&["--apply"])).is_err());
    }
}
