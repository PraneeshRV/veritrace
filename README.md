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
```

`verify` recomputes the chain and exits non-zero on any mismatch. With `--pubkey`, it additionally requires a valid signature **from that exact key** — a record re-signed by any other key is rejected (`UntrustedSigner`). Without `--pubkey`, a present signature is checked for validity but the signer is not pinned (you get a warning).

## Status

- **Done:** canonical model + sha256 hash-chain seal/verify · ed25519 signing + signer pinning · `blame` view · file sink **and** git-notes sink (`refs/notes/veritrace`) · Agent Trace / Co-Authored-By readers · CI verify gate ([.github/workflows/verify.yml](.github/workflows/verify.yml)) with a PR job-summary badge. 13 unit tests.
- **Next:** `MuginnSink` (`--features muginn`), GitIntelAI/Git AI readers, rebase/cherry-pick line survival, README shields badge.

See [SPEC.md](SPEC.md) for the full design, threat model, and milestones.

## Muginn integration

veritrace is standalone (zero Muginn dependency by default). Building with `--features muginn` enables a sink that pushes seals into a [Muginn](https://github.com/PraneeshRV/Project-Muginn) tamper-evident store and cross-links code attribution to memory provenance.

## License

Apache-2.0
