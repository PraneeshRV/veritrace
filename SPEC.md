# veritrace — SPEC

**One line:** the verification layer for AI-code attribution. Other tools record *what AI claims it wrote*; veritrace makes that record **tamper-evident, non-repudiable, and CI-verifiable** — without re-doing capture.

Status: core shipped (seal/verify/sign/blame; file, git-notes, Muginn sinks; CI gate; importers for Agent Trace, Git AI notes, Co-Authored-By). Remaining: Git AI per-session metadata enrichment + GitIntelAI YAML reader (both blocked on undocumented upstream schemas), deeper Muginn atom mapping. Standalone tool; optional Muginn integration.

---

## 1. Problem

By 2026, "git blame for AI code" is a crowded race:

| tool | what it does | trust model |
|---|---|---|
| GitIntelAI | Rust CLI, local, git refs, Claude Code `PostToolUse` hooks, cost/commit | **trusts agent self-report** |
| Git AI (usegitai) | git notes, agent/model/prompt, survives rebase | **trusts self-report** |
| AgentBlame | IDE gutter badges + hover | **trusts self-report** |
| code-provenance | per-line model/prompt-hash/confidence | **trusts self-report** |
| Agent Trace | open *spec* / vendor-neutral format | format only, no verification |

**Every one trusts the agent's self-report and none are tamper-evident.** The unsolved, repeatedly-named gap is *"cryptographic chain-of-custody for every AI-generated patch."* That gap is the product.

## 2. Scope

**In scope (the wedge):**
- Consume attribution records produced by *other* tools (interop, not capture).
- Seal a commit's attribution set into a tamper-evident hash chain.
- Optionally sign the chain head (non-repudiation).
- `verify` detects tamper / strip / reorder / forged-signature, with a CI exit code.
- A GitHub Action that turns `verify` into a PR check + badge.

**Out of scope (deliberately — others own it):**
- Capturing attribution (hooks/IDE plugins). We *read* what GitIntelAI / Git AI / Agent Trace already write.
- Cost dashboards, analytics SaaS.

## 3. Honest threat model (README must state this loudly)

- **Input is still agent self-report.** veritrace does **not** prove the agent told the truth at capture time. That is a fundamental limit of self-reported attribution; do not claim otherwise.
- **What veritrace guarantees:** once a record exists, it cannot be **altered, stripped, reordered, or forged** without detection. Signed seals are **non-repudiable** — a record bound to a dev's key can't later be denied or impersonated.
- This integrity-after-the-fact property is the entire credibility of the project. Never blur the line between "verified integrity" and "verified truth."

## 4. Architecture

```
Readers (pluggable)            normalize             Seal                    Sink
─────────────────────   ───────────────────   ──────────────────   ─────────────────────
Agent Trace files    ┐                        hash-chain head      git notes  (default)
Co-Authored-By       ┼─►  canonical record  ─► + optional ed25519 ─► .veritrace/  (file)
GitIntelAI git refs  ┤    set (per commit)      signature           Muginn backend (flag)
Git AI git notes     ┘                              │
                                                     ▼
                                       verify: recompute → compare
                                       → tamper/strip/reorder/forgery
                                       → exit code  →  CI badge
```

### 4.1 Canonical record
Aligned to Agent Trace fields so any compliant record round-trips:
`commit, path, start_line, end_line, model, agent, prompt_hash, author, timestamp`.
Hashed via a **deterministic length-prefixed encoding** (not raw JSON — key order is not guaranteed) → `record_hash = sha256(canonical_bytes)`.

### 4.2 Seal (tamper-evident chain)
Append-only hash chain over the commit's ordered records:
```
head_0 = sha256("veritrace-chain-v1")
head_i = sha256(head_{i-1} || record_hash_i)
seal.head = head_n
```
Seal artifact: `{ version, commit, algo, head, count, leaves[], signature? }`.
`leaves[]` (per-record hashes) localize *which* record was tampered and map back for `blame`.
Chain (not bare merkle) keeps it a simple mini-transparency-log; can still feed Muginn's merkle log as a sink.

### 4.3 Sink trait
```
trait Sink { fn write_seal(&self, &Seal) -> Result<()>; fn read_seal(&self, commit) -> Result<Option<Seal>>; }
```
- **Default `GitNotesSink`** — stores seal in `refs/notes/veritrace` (survives clone/push, zero deps beyond `git`).
- **`FileSink`** — `.veritrace/seals/<commit>.json` (offline/dev).
- **`MuginnSink`** (feature `muginn`) — push seal into Muginn's tamper-evident store + cross-link code attribution ↔ memory provenance. **Standalone has zero Muginn dependency unless this flag is on.**

### 4.4 Signing (M2)
ed25519 (opt-in) over `seal.head`. Default seals are **unsigned but still tamper-evident** (chain integrity) → avoids key-management friction for first-run adoption. `verify` of a signed seal that it cannot validate must **fail loudly**, never silently pass.

## 5. CLI

```
veritrace seal   --records <file.json> [--sink git|file] [--sign <key>] [-o <seal.json>]
veritrace verify --records <file.json> [--seal <seal.json> | --sink git]   # exit 0 ok / 1 fail
veritrace blame  <path>                                                     # AI/human + verified ✓/✗
```

## 6. Milestones

- **M1 (scaffold, this repo):** canonical model + hash-chain seal/verify (real, unit-tested) + `FileSink` + Co-Authored-By reader + Agent Trace reader. `seal`/`verify` runnable over a records JSON. `blame` stubbed.
- **M2:** ed25519 signing + key mgmt; `GitNotesSink`; GitHub Action + PR badge; tamper-demo GIF.
- **M3:** GitIntelAI-ref + Git AI-note readers; `MuginnSink`; rebase/cherry-pick line survival.

## 7. Go-to-market

- **PR badge** ("AI 38% • verified ✓") is the screenshot-able viral surface.
- **Money-shot demo:** tamper one record → CI flips red "provenance forged" (reuse Muginn's tamper-demo pattern).
- Position as **the reference verifier for the Agent Trace spec** → own the verify slot in that ecosystem.

## 8. Risks

| risk | mitigation |
|---|---|
| Agent Trace unratified, spec churn | thin reader/adapter layer absorbs changes |
| self-report limit misread as "proof of truth" | state boundary loudly in README + `verify` output |
| signing UX friction | unsigned hash-chain is the default; signing opt-in |
| name collision on GitHub/domain | verify before announcing (crates.io+npm already free) |
