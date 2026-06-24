# veritrace

**The verification layer for AI-code attribution.** Other tools record *what AI claims it wrote*. veritrace makes that record **tamper-evident, non-repudiable, and CI-verifiable** — without re-doing capture.

It reads attribution records that tools like [Agent Trace](https://agent-trace.dev/), GitIntelAI, and Git AI already produce, seals them into a tamper-evident hash chain, and fails your CI the moment a record is altered, stripped, reordered, or forged.

## What it is — and isn't

- ✅ **Guarantees:** once a record exists it cannot be altered, stripped, reordered, or (when signed) forged without detection.
- ❌ **Does not** prove the agent told the truth at capture time. The input is still self-reported attribution — that limit is fundamental, and veritrace never pretends otherwise.

This integrity-after-the-fact property is the whole point. We don't blur "verified integrity" with "verified truth."

## Quickstart

```bash
# tamper-evident chain only
cargo run -- seal   --records examples/records.json --out examples/records.seal.json
cargo run -- verify --records examples/records.json --seal examples/records.seal.json
# tamper any field in examples/records.json, then re-verify -> FAIL, exit 1
```

```bash
# signed + signer-pinned (non-repudiation)
cargo run -- keygen --priv-out signer.key --pub-out signer.pub      # keep signer.key secret
cargo run -- seal   --records examples/records.json --sign signer.key --out examples/records.seal.json
cargo run -- verify --records examples/records.json --seal examples/records.seal.json --pubkey signer.pub
```

```bash
# blame a file: per-range AI/human attribution + verified status
cargo run -- blame src/auth.rs --records examples/records.json \
  --seal examples/records.seal.json --pubkey examples/signer.pub

# store/read seals as git notes (refs/notes/veritrace) instead of files
cargo run -- seal   --records r.json --git-notes --commit <sha>
cargo run -- verify --records r.json --git-notes --commit <sha>

# import from external attribution formats into records, then seal/verify them
cargo run -- import coauthored  --commit <sha> --repo . > records.json   # git trailers
cargo run -- import agent-trace --file trace.json                        # Agent Trace spec
cargo run -- import gitai       --notes note.txt --commit <sha>          # Git AI notes
```

Importers normalize each format into the flat record array that `seal`/`verify` consume — so the full chain is e.g. `import agent-trace … | seal | verify`.

`verify` recomputes the chain and exits non-zero on any mismatch. With `--pubkey`, it additionally requires a valid signature **from that exact key** — a record re-signed by any other key is rejected (`UntrustedSigner`). Without `--pubkey`, a present signature is checked for validity but the signer is not pinned (you get a warning).

See the whole flow as a tamper demo: `bash scripts/demo.sh` (or render a GIF with `vhs scripts/demo.tape`).

## Surviving rebase

Run `bash scripts/enable-rebase-survival.sh` once per clone. It sets `notes.rewriteRef = refs/notes/veritrace` so git copies your seals onto rewritten commits across rebase/amend/cherry-pick. This migrates the seal to the new commit SHA; it does **not** re-map line numbers when surrounding code shifts — intra-file line drift is a separate, unsolved problem.

## Status

- **Done:** canonical model + sha256 hash-chain seal/verify · ed25519 signing + signer pinning · `blame` view · file / git-notes / Muginn sinks · importers: Agent Trace (full spec), Git AI notes (text structure), Co-Authored-By (git) · rebase survival via git note-rewriting · CI verify gate ([.github/workflows/verify.yml](.github/workflows/verify.yml)) with a PR job-summary badge · tamper-demo script + vhs tape. 18 unit tests.
- **Next:** Git AI per-session model/agent enrichment (metadata block schema undocumented upstream) · GitIntelAI `refs/ai/authorship` YAML reader (schema undocumented upstream — blocked on a real sample) · deeper Muginn atom mapping · README shields badge.

See [SPEC.md](SPEC.md) for the full design, threat model, and milestones.

## Muginn integration

veritrace is standalone — **zero compile-time dependency** on Muginn. `seal --muginn` shells out to `muginn ingest veritrace <seal>` (requires the `muginn` binary on PATH), recording the seal into a [Muginn](https://github.com/PraneeshRV/Project-Muginn) verifiable store so code-attribution provenance can be cross-linked with memory provenance.

> Status: the shell-out works end to end, but mapping a seal into meaningful Muginn *atoms* is still shallow (Muginn currently ingests the seal file as-is). Tightening that format alignment is tracked as future work — don't rely on it for deep cross-linking yet.

## License

Apache-2.0
