# ⚠️ Archived — 2026-07

**veritrace is no longer under active development.** The code works and the repo stays up as a
reference; I'm not shipping new features.

## Why
I'm consolidating everything I do around **AI red teaming** — finding how autonomous AI systems can
be manipulated. veritrace (a tamper-evident verification layer for AI-code attribution) is clean,
complementary-not-competing work, but it sits on the *build a tool* side rather than the *break a
system* side, and the attribution space is now set by [Agent Trace](https://agent-trace.dev/) and
Git AI — standards with backers I can't out-build solo. Right project, wrong person-hours for where
I'm heading.

## What it was
The verification layer for AI-code attribution: it reads records that Agent Trace / GitIntelAI /
Git AI already produce, seals them into a tamper-evident sha256 hash chain (deterministic
length-prefixed encoding, not JSON), and fails CI the moment a record is altered, stripped,
reordered, or forged. Ed25519 signing pins the signer (`UntrustedSigner` / `BadSignature` /
`MissingSignature`). `blame <path>` gives per-range AI/human + verified status; seals survive
rebase via git notes. Full Agent Trace + Git AI importers; 18 tests, e2e
`agent-trace → import → seal → verify` confirmed.

## What I took from it
- A one-day sprint from empty repo to a working, tested, CI-gated Rust tool — proof I can ship fast.
- Hash-chain sealing, Ed25519 verification, git-notes storage with rebase survival.
- Reading a live external spec (Agent Trace) and building a real importer against it.

## If you want this capability
Use Agent Trace or Git AI directly for capture. The tamper-evident-sealing idea here could later
live as a CI action on top of whichever standard wins — but that's a decision for when the standards
war settles, not now.
