# origin/master → main reconciliation notes

Date: 2026-12-01 (America/Chicago)

## Policy
- Default branch remains `main`.
- Merge commit preserves full `origin/master` history as second parent (no force-push, no history rewrite).
- This merge was clean against current `origin/master` (`421f949`, which already includes path-gates + rustfmt merges).
- Unique master-only Rust/Goose/docs/CI additions land in the tree.

## Excluded from landing tree (still on `origin/master`)
Zero-Python / hygiene exclusions from the merge result (commits remain reachable via merge parent):

- `deploy/*.py`, `deploy/__pycache__/**`
- `herdr/herdr_3d_office.py`
- `tools/codex_harness/*.py`

## Notes
- `crates/goose_dsl/` sources are retained as reference files from master but are **not** a workspace member (no `Cargo.toml` on master; Lemuria owns the packaged `goose_dsl`).
- `.env.example` is keys-only placeholders (no secret values).
- `code_audit_gate` contains literal private-key / `ghp_` **test fixtures** for the sanitizer (not live credentials).

## Unique master history preserved via merge parent
`git log --oneline origin/main..origin/master` at reconcile time includes CI/security gates, WhisperFlow/office, goose governor, compositor, FIPS/airgap, quota governor, rustfmt baseline, and path-gates merges.
