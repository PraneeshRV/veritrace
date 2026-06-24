# veritrace

**The verification layer for AI-code attribution.** Other tools record *what AI claims it wrote*. veritrace makes that record **tamper-evident, non-repudiable, and CI-verifiable** — without re-doing capture.

It reads attribution records that tools like [Agent Trace](https://agent-trace.dev/), GitIntelAI, and Git AI already produce, seals them into a tamper-evident hash chain, and fails your CI the moment a record is altered, stripped, reordered, or forged.

## What it is — and isn't

- ✅ **Guarantees:** once a record exists it cannot be altered, stripped, reordered, or (when signed) forged without detection.
- ❌ **Does not** prove the agent told the truth at capture time. The input is still self-reported attribution — that limit is fundamental, and veritrace never pretends otherwise.

This integrity-after-the-fact property is the whole point. We don't blur "verified integrity" with "verified truth."

## Quickstart (M1)

```bash
cargo run -- seal   --records examples/records.json
cargo run -- verify --records examples/records.json
# tamper any field in examples/records.json, then:
cargo run -- verify --records examples/records.json   # -> FAIL, exit 1
```

`seal` writes a tamper-evident seal to `.veritrace/seals/<commit>.json`; `verify` recomputes the chain and exits non-zero on any mismatch.

## Status

M1 scaffold: canonical model + hash-chain seal/verify (unit-tested) + file sink + Agent Trace / Co-Authored-By readers. `blame`, ed25519 signing, git-notes + Muginn sinks, and the GitHub Action land in M2/M3.

See [SPEC.md](SPEC.md) for the full design, threat model, and milestones.

## Muginn integration

veritrace is standalone (zero Muginn dependency by default). Building with `--features muginn` enables a sink that pushes seals into a [Muginn](https://github.com/PraneeshRV/Project-Muginn) tamper-evident store and cross-links code attribution to memory provenance.

## License

Apache-2.0
