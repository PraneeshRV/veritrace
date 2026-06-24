//! veritrace — tamper-evident verification layer for AI-code attribution.

mod chain;
mod io;
mod model;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "veritrace",
    version,
    about = "Tamper-evident verification layer for AI-code attribution"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Seal a commit's attribution records into a tamper-evident chain.
    Seal {
        #[arg(long)]
        records: PathBuf,
        #[arg(long, default_value = ".veritrace")]
        out_dir: PathBuf,
        /// Write the seal to this exact file instead of <out_dir>/seals/<commit>.json.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Override the commit id (defaults to the records' commit field).
        #[arg(long)]
        commit: Option<String>,
    },
    /// Verify records against a stored seal. Exit 1 on mismatch/tamper.
    Verify {
        #[arg(long)]
        records: PathBuf,
        #[arg(long, default_value = ".veritrace")]
        out_dir: PathBuf,
        /// Read the seal directly from this file instead of the out_dir lookup.
        #[arg(long)]
        seal: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
    },
    /// Show AI/human attribution for a file with verified status. (M1: stub)
    Blame { path: PathBuf },
}

fn resolve_commit(records: &[model::AttributionRecord], override_: Option<String>) -> Result<String> {
    if let Some(c) = override_ {
        return Ok(c);
    }
    let first = records.first().context("no records to seal/verify")?;
    Ok(first.commit.clone())
}

fn short(commit: &str) -> &str {
    &commit[..commit.len().min(12)]
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Seal { records, out_dir, out, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let seal = chain::seal(&commit, &recs);
            match out {
                Some(p) => io::write_seal_file(&p, &seal)?,
                None => io::FileSink::new(&out_dir).write_seal(&seal)?,
            }
            println!(
                "sealed {} records for {} -> head {}",
                seal.count,
                short(&commit),
                seal.head
            );
        }
        Cmd::Verify { records, out_dir, seal, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let seal = match seal {
                Some(p) => io::read_seal_file(&p)?,
                None => io::FileSink::new(&out_dir)
                    .read_seal(&commit)?
                    .with_context(|| format!("no seal found for commit {commit}"))?,
            };
            let report = chain::verify(&recs, &seal);
            if report.ok {
                println!("OK: {} records verified for {}", seal.count, short(&commit));
            } else {
                eprintln!("FAIL ({}): {:?}", short(&commit), report.verdict);
                std::process::exit(1);
            }
        }
        Cmd::Blame { path } => {
            bail!(
                "blame is not implemented in M1 (see SPEC.md milestones); path was {}",
                path.display()
            );
        }
    }
    Ok(())
}
