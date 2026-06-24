//! veritrace — tamper-evident verification layer for AI-code attribution.

mod chain;
mod io;
mod model;
mod sign;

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
    /// Generate an ed25519 signing keypair (hex-encoded).
    Keygen {
        /// Where to write the secret signing key (chmod 600 on unix). KEEP SECRET.
        #[arg(long)]
        priv_out: PathBuf,
        /// Where to write the public verifying key (commit/share this).
        #[arg(long)]
        pub_out: PathBuf,
    },
    /// Seal a commit's attribution records into a tamper-evident chain.
    Seal {
        #[arg(long)]
        records: PathBuf,
        #[arg(long, default_value = ".veritrace")]
        out_dir: PathBuf,
        /// Write the seal to this exact file instead of <out_dir>/seals/<commit>.json.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Sign the seal head with this ed25519 secret key file (hex).
        #[arg(long)]
        sign: Option<PathBuf>,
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
        /// Require a valid signature from this trusted public key file (hex).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
    },
    /// Show AI/human attribution for a file with verified status. (M1: stub)
    Blame { path: PathBuf },
}

fn read_key_hex(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .with_context(|| format!("reading key {}", path.display()))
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
        Cmd::Keygen { priv_out, pub_out } => {
            let (sk, vk) = sign::generate();
            std::fs::write(&priv_out, hex::encode(sk.to_bytes()))
                .with_context(|| format!("writing signing key {}", priv_out.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&priv_out, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::write(&pub_out, hex::encode(vk.to_bytes()))
                .with_context(|| format!("writing verifying key {}", pub_out.display()))?;
            println!(
                "signing key -> {} (KEEP SECRET) | verifying key -> {}",
                priv_out.display(),
                pub_out.display()
            );
        }
        Cmd::Seal { records, out_dir, out, sign, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let mut seal = chain::seal(&commit, &recs);
            if let Some(keyfile) = sign {
                let sk = sign::signing_key_from_hex(&read_key_hex(&keyfile)?)?;
                seal.signature = Some(sign::sign_head(&sk, &seal.head)?);
            }
            match out {
                Some(p) => io::write_seal_file(&p, &seal)?,
                None => io::FileSink::new(&out_dir).write_seal(&seal)?,
            }
            println!(
                "sealed {} records for {} ({}) -> head {}",
                seal.count,
                short(&commit),
                if seal.signature.is_some() { "signed" } else { "unsigned" },
                seal.head
            );
        }
        Cmd::Verify { records, out_dir, seal, pubkey, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let seal = match seal {
                Some(p) => io::read_seal_file(&p)?,
                None => io::FileSink::new(&out_dir)
                    .read_seal(&commit)?
                    .with_context(|| format!("no seal found for commit {commit}"))?,
            };
            let trusted = match pubkey {
                Some(p) => Some(sign::verifying_key_from_hex(&read_key_hex(&p)?)?),
                None => None,
            };
            let report = chain::verify(&recs, &seal, trusted.as_ref());
            for w in &report.warnings {
                eprintln!("warning: {w}");
            }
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
