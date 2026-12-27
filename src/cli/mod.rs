//! Command-line parsing and terminal output for the binary.

mod parser;
pub mod render;

pub use parser::{help_text, parse, CliCommand};
