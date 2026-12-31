// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::process::ExitCode;

use clap::Parser;
use popspqc_cli::cli::{Cli, Commands, AGPL_NOTICE};
use popspqc_cli::commands;
use popspqc_cli::error::EXIT_USAGE_ERROR;

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.license {
        println!("{AGPL_NOTICE}");
        return ExitCode::SUCCESS;
    }

    let result = match cli.command {
        None => {
            eprintln!("No command specified. Run `popspqc --help` or `popspqc --license`.");
            return ExitCode::from(EXIT_USAGE_ERROR);
        }
        Some(Commands::RulesValidate) => commands::rules_validate::execute(),
        Some(Commands::Scan(args)) => commands::scan::execute(*args),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            err.exit_code()
        }
    }
}
