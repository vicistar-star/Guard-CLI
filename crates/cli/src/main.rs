use clap::{Parser, Subcommand};
use colored::Colorize;
use soroban_guard_analyzer::scan_directory;
use soroban_guard_checks::{Finding, Severity};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "soroban-guard")]
#[command(
    about = "Soroban Guard Core — static analyzer for Soroban smart contracts",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a directory tree for vulnerability patterns
    Scan {
        /// Path to the contract crate or folder containing Rust sources
        path: PathBuf,
        /// Print findings as JSON (`{ "findings": [...] }`)
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan { path, json } => match scan_directory(&path) {
            Ok(findings) => {
                if json {
                    if let Err(e) = print_json(&findings) {
                        eprintln!("{} {}", "error:".red().bold(), e);
                        std::process::exit(2);
                    }
                } else {
                    print_pretty(&findings, path.display().to_string());
                }
                let any_high = findings
                    .iter()
                    .any(|f| matches!(f.severity, Severity::High));
                if any_high {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("{} {}", "error:".red().bold(), e);
                std::process::exit(2);
            }
        },
    }
}

fn print_json(findings: &[Finding]) -> Result<(), serde_json::Error> {
    #[derive(serde::Serialize)]
    struct Out<'a> {
        findings: &'a [Finding],
    }
    let json = serde_json::to_string_pretty(&Out { findings })?;
    println!("{json}");
    Ok(())
}

fn print_pretty(findings: &[Finding], root_label: String) {
    println!();
    println!(
        "{} {}",
        "Soroban Guard Core".cyan().bold(),
        format!("(scan: {})", root_label).dimmed()
    );
    println!();

    if findings.is_empty() {
        println!("  {}", "No issues found.".green());
        println!();
        return;
    }

    println!(
        "  {} finding(s):\n",
        findings.len().to_string().yellow().bold()
    );

    let mut by_file: std::collections::BTreeMap<&str, Vec<&Finding>> =
        std::collections::BTreeMap::new();
    for f in findings {
        by_file.entry(&f.file_path).or_default().push(f);
    }
    let mut global_idx = 0;

    for (file_path, file_findings) in &by_file {
        println!(
            "  {} ({} {})",
            file_path.bright_white(),
            file_findings.len(),
            if file_findings.len() == 1 {
                "finding"
            } else {
                "findings"
            }
        );

        for f in file_findings {
            global_idx += 1;
            let sev = match f.severity {
                Severity::High => "HIGH".red().bold(),
                Severity::Medium => "MEDIUM".yellow().bold(),
                Severity::Low => "LOW".white(),
            };
            println!(
                "    {}  {}  {}  {}",
                format!("[{}]", global_idx).dimmed(),
                sev,
                format!("line {}", f.line).bright_white(),
                f.check_name.cyan()
            );
            println!("           {} `{}`", "function:".dimmed(), f.function_name);
            println!("           {}", f.description);
            println!();
        }
    }
}
