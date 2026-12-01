# Contributing to Atlantis

## Layout

Atlantis is a Cargo workspace under `crates/`:

| Crate | Role |
| :--- | :--- |
| `atlantis_protocol` | Shared protocol types |
| `tide_ledger` | Double-entry / Tide Ledger |
| `home_node` | Node binary + auth/API surface |
| `ai_gate` | AI gate helpers |
| `solana_programs` | Token-2022 / settlement programs |
| `olympus` | Olympus-side helpers |
| `kuroshio_mesh` | Mesh transport types |
| `tr7n7t7_car_sentry` | Car sentry edge binary |

Sibling trees (`Lemuria/`, umbrella `Kuroshio Gyre/`) are separate checkouts and may not share this remote.

## Prerequisites

- Rust stable toolchain (`rustfmt`, `clippy`)
- `libsqlite3-dev` (or equivalent) for ledger tests

## Local checks (match PR CI)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -W clippy::all
cargo test --workspace --locked
```

Release builds for Raspberry Pi remain on the existing tag workflow:

```text
.github/workflows/release-aarch64.yml
```

Do not remove or weaken that workflow when changing PR CI.

## Pull requests

1. Branch from `master` (or the maintainer-designated production branch when syncing host state).
2. Keep PRs focused; avoid bundling unrelated production WIP.
3. Ensure CI is green (fmt / clippy / test).
4. Never commit secrets; use `.env.example` as the env contract.

## License

Contributions are accepted under the repository `LICENSE` (MIT). `Cargo.toml` may also declare `MIT OR Apache-2.0` for crate metadata — ask a maintainer before changing license files.
