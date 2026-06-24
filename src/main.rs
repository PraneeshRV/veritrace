//! veritrace — tamper-evident verification layer for AI-code attribution.

mod blame;
mod chain;
mod io;
mod model;
mod readers;
mod sign;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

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
        /// Store the seal as a git note under refs/notes/veritrace instead of a file.
        #[arg(long)]
        git_notes: bool,
        /// Also ingest the seal into a Muginn store (`muginn ingest veritrace <seal>`).
        #[arg(long)]
        muginn: bool,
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
        /// Read the seal from a git note under refs/notes/veritrace.
        #[arg(long)]
        git_notes: bool,
        /// Require a valid signature from this trusted public key file (hex).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
    },
    /// Show AI/human attribution for a file, with verified status.
    Blame {
        path: PathBuf,
        #[arg(long)]
        records: PathBuf,
        #[arg(long, default_value = ".veritrace")]
        out_dir: PathBuf,
        #[arg(long)]
        seal: Option<PathBuf>,
        #[arg(long)]
        git_notes: bool,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        commit: Option<String>,
    },
    /// Import attribution from an external source into Agent Trace records (stdout or --out).
    Import {
        #[command(subcommand)]
        src: ImportSrc,
    },
}

#[derive(Subcommand)]
enum ImportSrc {
    /// Co-Authored-By trailers from a real git commit (coarse, commit-level).
    Coauthored {
        #[arg(long)]
        commit: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// An Agent Trace document (https://agent-trace.dev) flattened to records.
    AgentTrace {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// A Git AI note (refs/notes/ai), from a file or read from git by commit.
    Gitai {
        /// Read the note text from this file instead of git.
        #[arg(long)]
        notes: Option<PathBuf>,
        /// Read the note from refs/notes/ai for this commit (requires a git repo).
        #[arg(long)]
        commit: Option<String>,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn emit_records(recs: &[model::AttributionRecord], out: Option<PathBuf>) -> Result<()> {
    let json = serde_json::to_string_pretty(recs)?;
    match out {
        Some(p) => {
            std::fs::write(&p, &json).with_context(|| format!("writing {}", p.display()))?;
            eprintln!("imported {} records -> {}", recs.len(), p.display());
        }
        None => println!("{json}"),
    }
    Ok(())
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

fn read_key_hex(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .with_context(|| format!("reading key {}", path.display()))
}

/// Load a seal from (in precedence order) an explicit file, git notes, or the file sink.
fn load_seal(
    seal_file: Option<&Path>,
    git_notes: bool,
    out_dir: &Path,
    commit: &str,
) -> Result<Option<chain::Seal>> {
    if let Some(p) = seal_file {
        return Ok(Some(io::read_seal_file(p)?));
    }
    if git_notes {
        return io::GitNotesSink::new(".").read_seal(commit);
    }
    io::FileSink::new(out_dir).read_seal(commit)
}

fn load_trusted(pubkey: Option<&Path>) -> Result<Option<ed25519_dalek::VerifyingKey>> {
    match pubkey {
        Some(p) => Ok(Some(sign::verifying_key_from_hex(&read_key_hex(p)?)?)),
        None => Ok(None),
    }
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
        Cmd::Seal { records, out_dir, out, git_notes, muginn, sign, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let mut seal = chain::seal(&commit, &recs);
            if let Some(keyfile) = sign {
                let sk = self::sign::signing_key_from_hex(&read_key_hex(&keyfile)?)?;
                seal.signature = Some(self::sign::sign_head(&sk, &seal.head)?);
            }
            match &out {
                Some(p) => io::write_seal_file(p, &seal)?,
                None if git_notes => io::GitNotesSink::new(".").write_seal(&seal)?,
                None => io::FileSink::new(&out_dir).write_seal(&seal)?,
            }
            println!(
                "sealed {} records for {} ({}) -> head {}",
                seal.count,
                short(&commit),
                if seal.signature.is_some() { "signed" } else { "unsigned" },
                seal.head
            );
            if muginn {
                let id = io::MuginnSink { agent: "veritrace".into() }.ingest(&seal, &out_dir)?;
                println!("muginn atom: {id}");
            }
        }
        Cmd::Verify { records, out_dir, seal, git_notes, pubkey, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let seal = load_seal(seal.as_deref(), git_notes, &out_dir, &commit)?
                .with_context(|| format!("no seal found for commit {commit}"))?;
            let trusted = load_trusted(pubkey.as_deref())?;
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
        Cmd::Blame { path, records, out_dir, seal, git_notes, pubkey, commit } => {
            let recs = io::read_records(&records)?;
            let commit = resolve_commit(&recs, commit)?;
            let path_str = path.to_string_lossy();

            let status = match load_seal(seal.as_deref(), git_notes, &out_dir, &commit)? {
                None => "unsealed (run `veritrace seal`)".to_string(),
                Some(s) => {
                    let trusted = load_trusted(pubkey.as_deref())?;
                    let report = chain::verify(&recs, &s, trusted.as_ref());
                    if report.ok {
                        "verified \u{2713}".to_string()
                    } else {
                        format!("UNVERIFIED \u{2717} {:?}", report.verdict)
                    }
                }
            };

            let rows = blame::blame_view(&recs, &path_str);
            println!("{path_str}  [{status}]");
            if rows.is_empty() {
                println!("  (no attribution records for this path)");
            }
            for row in rows {
                println!("  L{}-{}\t{}", row.start, row.end, row.who());
            }
        }
        Cmd::Import { src } => match src {
            ImportSrc::Coauthored { commit, repo, out } => {
                let recs = io::import_coauthored(&repo, &commit)?;
                emit_records(&recs, out)?;
            }
            ImportSrc::AgentTrace { file, out } => {
                let data = std::fs::read_to_string(&file)
                    .with_context(|| format!("reading {}", file.display()))?;
                let recs = readers::agent_trace::flatten(&data)?;
                emit_records(&recs, out)?;
            }
            ImportSrc::Gitai { notes, commit, repo, out } => {
                let (text, commit_id) = match notes {
                    Some(p) => {
                        let t = std::fs::read_to_string(&p)
                            .with_context(|| format!("reading {}", p.display()))?;
                        (t, commit.clone().unwrap_or_default())
                    }
                    None => {
                        let c = commit
                            .clone()
                            .context("git AI import needs --notes <file> or --commit <sha>")?;
                        (io::read_gitai_note(&repo, &c)?, c)
                    }
                };
                let recs = readers::gitai::parse_notes(&text, &commit_id)?;
                emit_records(&recs, out)?;
            }
        },
    }
    Ok(())
}
