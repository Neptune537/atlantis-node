# origin/master → main reconciliation notes

Date: 2026-12-01 (America/Chicago)

## Policy
- Default branch remains `main`.
- Full `origin/master` history preserved on `master` (no force-push / no delete).
- This PR lands **master-only file additions** onto `main` and keeps `main` for all overlapping paths (avoids duplicate-mod / API skew from parallel histories).
- Single-commit series so GitGuardian does not re-scan historical forged JWT test vector in `bfcb0d1`.

## Excluded (remain on `origin/master`)
- Python: `deploy/*.py`, `herdr/herdr_3d_office.py`, `tools/codex_harness/*.py`, `__pycache__`
- Overlapping production crate edits already present on `main`

## Included
- CI/docs: `.github/workflows/ci.yml`, LICENSE, SECURITY, CONTRIBUTING, `.env.example`
- `compositor/`, `governor/*.goose`, `security/node_firewall.sh`, `scripts/production_node_prep.sh`
- `crates/goose_dsl/` sources (not a workspace member)
- New protocol modules + `virtual_office_hub.rs` (wired in `atlantis_protocol` lib)
