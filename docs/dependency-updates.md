# Dependency updates and the MSRV

Renovate (the Mend-hosted GitHub app) opens every dependency PR, and nobody needs to run `cargo update` by hand. This doc
covers the MSRV policy, how it and Renovate fit together, the cargo-side three-day window, and what an MSRV raise
touches. Read it before merging or closing a
Renovate PR, or before touching `rust-version`.

## MSRV policy

- **Promise**: we support the Rust releases from the last 12 months. `rust-version` in the root `Cargo.toml` is the
  oldest stable released within that window (or older, if nothing needs newer).
- **Raising it** is a minor version bump (0.x: the `x`), with a **Breaking** changelog line. Raise it when a dependency
  or a language feature needs it; don't chase the window for its own sake.
- **Held at 1.90 for OSS Verify**: its proof builds use rustc 1.90 (`nightly-2025-07-16`), and a `rust-version` above
  that needs a patch on their side. So a raise also waits for OSS Verify's toolchain, unless a dependency forces it
  (`crates/smb2/fuzz/CLAUDE.md`).
- **Scope**: what consumers compile, so the library (every feature, smol-only too) and the CLI binary. Tests,
  examples, and dev-dependencies run on stable only.
- ❌ **Never cap a dependency in `Cargo.toml` for the MSRV** (like `aes = ">=0.9.1, <0.9.3"`). A cap forces every
  consumer's graph onto the old version, even consumers on a new Rust (it held Cmdr on old `sha2`). Consumers on the
  MSRV get a buildable version from Cargo's MSRV-aware resolver instead (`resolver = "3"`, the edition 2024 default,
  or `resolver.incompatible-rust-versions = "fallback"`).

## How CI checks the MSRV

The `msrv` job (and `just msrv`) runs `cargo update` with `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` on the
MSRV toolchain before `cargo check`, so it builds the graph a consumer on the MSRV would resolve, never the committed
`Cargo.lock`. `just msrv` puts the committed `Cargo.lock` back afterward and builds into `target/msrv`.

So the committed `Cargo.lock` is free to hold versions that need a newer Rust: it serves our stable-only tests and the
CLI binary we ship. A red `msrv` job means a consumer on the MSRV really can't build us: a dependency raised its MSRV
in a version our `Cargo.toml` floor requires, or it published no version our MSRV can build. Raise our MSRV, or (rarely)
lower our floor.

## Why Renovate can't keep `Cargo.lock` MSRV-compatible

Verified on 2026-10-27 against Renovate `main` (`lib/modules/manager/cargo/artifacts.ts`) and by running Renovate
44.181.0 locally (`--platform=local --dry-run=lookup`) with cargo 1.99.1:

- **In-range updates force the version.** With `rangeStrategy: "update-lockfile"` (cargo's default under `auto`),
  Renovate runs `cargo update --package <crate>@<locked> --precise <new>`, then `cargo update --workspace`. `--precise`
  ignores the MSRV-aware resolver: in a `rust-version = "1.87"` crate it took `sha2` 0.11.0 → 0.11.1 ("requires Rust
  1.88"), and the `--workspace` pass kept it. That's how smb2 PR #25 and mtp-rs PR #48 went red on the MSRV jobs
  while touching only `Cargo.lock`.
- **`constraintsFiltering: "strict"` with `constraints.rust` doesn't fix it.** The `crate` datasource does attach each
  release's `rust_version`, but the comparison is unreliable: `"1.87"` let `serial_test` 4.0.1 (`rust_version`
  "1.93.1") through, a range like `"<=1.88.0"` filtered out every release (compatible ones too), and
  `semver-coerced` constraint versioning let 4.0.1 through again. Renovate doesn't read `rust-version` from
  `Cargo.toml` either (renovatebot/renovate#26314, open).
- **`lockFileMaintenance` runs a plain `cargo update`**, but resolves with whatever cargo Renovate runs (latest stable,
  since Renovate ignores `rust-version`), so the refreshed `Cargo.lock` isn't MSRV-shaped either.

Hence the split: Renovate keeps `Cargo.lock` current (per-crate `--precise` bumps plus a weekly lock refresh, both
behind the three-day window), and the MSRV job checks the consumer's view independently.

## The three-day window in cargo

`.cargo/config.toml` sets `registry.global-min-publish-age = "3 days"`, which cargo reads from any directory in the
repo (the fuzz harness, the benchmarks, and CI included). Resolution skips a younger version, so `cargo update` and
`cargo add` respect the window by themselves; versions already in a `Cargo.lock` stay accepted, so builds never break.

- **Cargo 1.100+** honors it (verified on cargo 1.100.1: a dry-run `cargo update` held `autocfg` 1.5.2, published 45
  hours earlier, 2026-12-16). Older cargo, the MSRV jobs' 1.90 included, ignores the key and resolves without the gate,
  which is fine there: the MSRV job's fresh resolution is a throwaway check, never committed.
- **Override once**, for an advisory fix that can't wait, with nothing to undo:
  `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>`.
- **Publishing the CLI** right after the library needs the same override, since the new `smb2` is minutes old:
  `just release-dry-cli` and `just release-publish-cli` set it for those two commands (`docs/releasing.md`).
- ❗ A full re-resolve (bare `cargo update`, Renovate's lock maintenance) fails outright while a manifest requires a
  version younger than three days, or when upstream yanks every older release. It clears by itself once the release
  turns three days old.

## How Renovate is set up

- **Config**: `renovate.json`. Every package rule has a `description` with its reason, so read those first.
- **Release age**: every update waits three days after release (`minimumReleaseAge`), and cargo enforces the same window
  locally (see "The three-day window in cargo" above).
- **Cargo range strategy**: `update-lockfile`, pinned by a rule. In-range updates move only `Cargo.lock`; a `Cargo.toml`
  floor is a promise to consumers and moves only on purpose (a fix we need, a major bump).
- **Non-major updates**: one grouped PR, weekly before 6am Monday (Europe/Budapest), automerged once CI is green.
- **Major updates**: one grouped PR, monthly on the 1st, never automerged.
- **Security fixes**: immediate PRs, automerged.
- **Lock file maintenance**: one PR, weekly before 6am Monday, runs a plain `cargo update` in every lockfile: the
  workspace's `Cargo.lock`, `crates/smb2/fuzz/`, `benchmarks/read-ahead/`, and `benchmarks/smb-listing/`. It's for
  indirect deps a manifest range already admits, which no per-crate PR ever moves (the fuzz harness carried a `cmov`
  advisory on 2026-10-27 and a yanked `serde` until 2026-12-15 that way).
  - **Age gate**: the top-level `minimumReleaseAgePackageManagerSync` (experimental in Renovate) hands the three-day
    window to cargo as `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE`, and `.cargo/config.toml` sets the same. Without the
    flag, the branch has no release timestamp and Renovate holds it forever.
  - **Automerges on green.** One that breaks the build goes red and waits for Cmdr's weekly `/weekly-upgrades` pass,
    which takes its lockfiles (`git checkout origin/<its branch> -- <lockfiles>`) and fixes what broke.
  - **PR CI builds the fuzz harness** with `--locked` (`fuzz-build.yml`, called from `ci.yml` and gated by `CI OK`), so
    a fuzz lockfile that doesn't build goes red on its PR. CI doesn't fuzz; `fuzz.yml` runs the targets on its Monday
    04:15 UTC schedule.
- **Ubuntu runner**: the Homebrew publish job pins a GA image (`ubuntu-26.04`, GA per actions/runner-images#14748,
  checked 2026-11-17), since it only runs at release time. Renovate manages it; a future preview image arriving as a
  major update needs the same check before merging.
- **Not managed**: the Rust toolchain in workflows (moves with the MSRV), `dist`'s generated release workflow, and
  `benchmarks/smb/**`. Their rules say why.

## Raising the MSRV

Touch every one of these in the same commit:

- `Cargo.toml`: workspace `rust-version`.
- `.github/workflows/ci.yml`: the `msrv` job's name and `toolchain`.
- `justfile`: the `msrv` recipe (comments, the `rustup run` probe, every `cargo +1.xx.0`) and the header lines.
- `README.md` and `crates/smb2/README.md`: the MSRV badge and the MSRV paragraph.
- `CONTRIBUTING.md`: the MSRV section and the "Submitting changes" step.
- `.github/workflows/fuzz-build.yml` and `crates/smb2/fuzz/CLAUDE.md`: the OSS Verify notes (a raise past its toolchain
  needs `--ignore-rust-version` back on the `fuzz-build.yml` build).
- `CHANGELOG.md`: a **Breaking** entry ("The MSRV is now Rust B (was A)"), and a minor version bump at release.
