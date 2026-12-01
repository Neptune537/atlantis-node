# Security Policy

## Supported versions

| Version / branch | Supported |
| :--- | :---: |
| `master` (tagged releases `v*`) | Yes |
| Local production branches | Best-effort (operator-owned) |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security-sensitive reports.

1. Email or DM the maintainer account that owns `Neptune537/atlantis-node` with a short description, impact, and reproduction notes.
2. Allow a reasonable window for triage before any public disclosure.
3. Include affected binary/crate names when known (`home_node`, `tide_ledger`, auth API, Sonar, vault endpoints).

## Operational secrets (operators)

- Never commit `.env`, vault tokens, OAuth client secrets, recovery codes, or private keys.
- Prefer environment variables and the Atlantis vault API over hardcoded host paths.
- Rotate any credential that may have been world-readable on a shared host.
- Keep recovery codes and SSH keys outside the git tree (password manager or encrypted store).

## Secret scanning guidance

- Before push: `git status` and ensure `.env`, `*.pem`, `*recovery*`, and token files are ignored.
- Recommended: enable GitHub secret scanning + push protection on `atlantis-node`.
- Optional local check: `gitleaks detect --source .` (or equivalent) on changed paths.
- CI should never print secret values; use repository Secrets / Environments for deploy keys.

## Scope notes

This policy covers the Atlantis node workspace. Lemuria and the Kuroshio Gyre umbrella tree may use separate remotes or none; treat host-local secrets with the same care until those trees are versioned.
