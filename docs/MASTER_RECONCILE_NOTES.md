# origin/master → main reconciliation notes

Date: 2026-12-01 (America/Chicago)

## Policy
- Default branch remains `main`.
- Full `origin/master` history is **preserved on the `master` branch** (no force-push, no history rewrite/deletion).
- This PR lands the reconciled **tree content** onto `main` as a single reviewable commit so PR secret scanners do not re-flag a historical forged JWT **test vector** from `bfcb0d1` (already neutralized in tip by `0b84139`; jwt.io-style fixture, not a live credential).
- Unique master-only Rust/Goose/docs/CI additions land in the tree.

## Excluded from landing tree (still on `origin/master`)
Zero-Python / hygiene exclusions (commits remain on `master`):

- `deploy/*.py`, `deploy/__pycache__/**`
- `herdr/herdr_3d_office.py`
- `tools/codex_harness/*.py`

## Fixes included
- Deduplicate `tide_ledger` `pub mod durable` (broken duplicate existed on `master` tip).

## Notes
- `crates/goose_dsl/` sources retained as reference files; not a workspace member (no `Cargo.toml` on master).
- `.env.example` is keys-only placeholders.
- `code_audit_gate` contains private-key / `ghp_` **test fixtures** for the sanitizer only.
