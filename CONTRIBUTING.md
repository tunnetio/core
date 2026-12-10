# Contributing to Tunnet core

Thanks for your interest in contributing to Tunnet core.

Tunnet is under active development and is still pre-1.0. The project favors clean architecture, modern tooling, and correctness over preserving legacy behavior or backward compatibility.

## Development requirements

### Required

* **Rust 1.98.1**
* **Git**
* A platform-appropriate native build toolchain

The Rust toolchain is pinned by `rust-toolchain.toml`.

### Linux

Linux development additionally requires **mold**.

Tunnet configures Cargo to use mold automatically for `x86_64-unknown-linux-gnu` builds through `.cargo/config.toml`.

### Recommended

* **cargo-nextest** for running the Rust test suite

```sh
cargo install cargo-nextest --locked
```

## Getting started

```sh
git clone https://github.com/tunnetio/core.git tunnet-core
cd tunnet-core
```

If you use `rustup`, entering the repository will automatically select the Rust version defined in `rust-toolchain.toml`.

## Building

Build the Rust workspace with:

```sh
cargo build --workspace
```

Managed mode (used by the managed product in [tunnetio/Tunnet](https://github.com/tunnetio/Tunnet)) is behind a `managed` cargo feature, on by default, so the default build is what gets released. The Direct-only (P2P) configuration must keep building and passing tests:

| Crate | Default | Direct-only |
|---|---|---|
| `tunnet-common`, `tunnet-client` | `managed` | `--no-default-features` |
| `tunnet-core` | all features, including `managed` | `--no-default-features --features direct,send,serve,tunnel,dns,recording,local_api` |
| `tunnet-agent` (`tunnetd`) | `daemon` = `daemon-base` + `host-dns` + `managed` + `posture` + `policy` | `--no-default-features --features daemon-base,host-dns` |
| `tunnet-cli` (`tunnet`) | `managed` | `--no-default-features` |
| `tunnet-mobile` | `managed` | `--no-default-features` |
| `tunnet` (SDK) | `managed` | `--no-default-features --features direct` |

Code that only exists for Managed mode goes behind `#[cfg(feature = "managed")]`. CI runs clippy and the tests in both configurations.

## Testing

Rust tests should preferably be run with:

```sh
cargo nextest run --workspace
```

## Formatting and linting

Before submitting a change, make sure the relevant checks pass.

For Rust:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features
```

## Contribution guidelines

Keep changes focused and maintainable.

Tunnet is currently pre-1.0, so contributors should not preserve outdated APIs, compatibility layers, deprecated code, or legacy architecture unless there is a concrete reason to do so.

Breaking changes are acceptable when they result in a better design.

When changing existing systems:

* prefer fixing the underlying abstraction instead of adding workarounds;
* remove obsolete code when replacing it;
* avoid compatibility shims unless they serve a current requirement;
* add or update tests for changed behavior;
* keep dependencies and implementation choices reasonably current;
* follow existing project conventions and component boundaries.

Additional engineering guidance for automated coding agents is documented in `AGENTS.md`.

## Pull requests

Before opening a pull request:

1. Make sure the project builds for the affected components.
2. Run the relevant tests.
3. Run formatting and linting checks.
4. Remove temporary debugging code and unrelated changes.
5. Document user-visible or architectural changes when appropriate.

Pull requests should explain what changed and why.

Large architectural changes should include enough context for reviewers to understand the intended design, rather than only describing the resulting diff.

## Third-party and generated material

Do not submit material that you do not have the right to contribute.

Clearly disclose copied or adapted third-party code, documentation, media, or data, including its source and license when relevant.

Substantial AI-generated or tool-generated contributions should be reviewed by the contributor as if they had written the code themselves. The contributor remains responsible for correctness, licensing, security, and provenance.

Do not commit credentials, confidential information, private keys, malicious code, or proprietary material that you are not authorized to publish.

## Developer Certificate of Origin

Every commit must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/): add a `Signed-off-by:` line with your real name and email, which `git commit -s` does for you. By signing off you certify that you have the right to submit the change under the license of the files it touches.

## Licensing

Each crate declares its license (MPL-2.0 or Apache-2.0) in its `Cargo.toml`. Contributions are accepted under the license of the files they change. Third-party material remains governed by its own license.

See `LICENSE`, the license texts under `licenses/`, and `TRADEMARKS.md`.

## Review and acceptance

Submitting a contribution does not guarantee that it will be merged.

Changes may be rejected for technical, architectural, security, licensing, maintenance, or product reasons.
