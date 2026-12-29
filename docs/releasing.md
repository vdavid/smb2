# Releasing to crates.io

This repo is a Cargo workspace with two published crates:

- `smb2` (library, `crates/smb2/`)
- `smb2-cli` (CLI binary, `crates/smb2-cli/`; the binary it installs is named `smb2`)

Publishing is manual — no CI automation.

## Prerequisites

- A crates.io API token configured via `cargo login`
- `cargo-audit` and `cargo-deny` installed (`just install-tools` if you haven't)
- Docker running locally (the Docker integration suites are part of the pre-release gate)
- Optional: a NAS (with its scratch share) + Pi reachable via the credentials in `.env` for `just check-live-nas`

## Versioning

- The **library** version is the API contract downstream consumers track, and it's also what the CLI's
  `smb2 = { version = "X.Y.Z", path = "../smb2" }` dep names. Bump it with normal SemVer rules.
- The **CLI** version moves independently. A CLI-only fix bumps only the CLI.
- When you bump the library, bump the CLI's `smb2 = "X.Y.Z"` in the same commit. Usually you release both together.

## What ships

Each package's root is its own crate directory, so the shared files at the repo root — `docs/`, `benchmarks/`,
`justfile`, the lint configs, `CHANGELOG.md`, `CONTRIBUTING.md`, `LICENSE-*`, `.github/` — are outside both packages
and never ship. The library's `exclude` only has to strip `tests/`, which is dev-only; `fuzz/` is auto-excluded by
Cargo as a nested package. Fixtures the published crate embeds — the `testing` feature's consumer Docker files and the
ccache test vectors — live under `src/` (`src/testing/fixtures/`, `src/auth/kerberos/fixtures/`), so excluding
`tests/` wholesale ships nothing the crate needs. Re-check the `exclude` lists if you add a directory inside a crate
that shouldn't ship, or an `include_str!`/`include_bytes!` that reaches outside `src/`.

## Steps

1. **Bump version** in `crates/smb2/Cargo.toml` (and/or `crates/smb2-cli/Cargo.toml`). Follow
   [SemVer](https://semver.org/): pre-1.0, treat **minor** as breaking.
   - Adding a variant to a non-`#[non_exhaustive]` enum, removing or renaming a public item, or tightening a trait bound
     is breaking. When unsure, search for the symbol in `apps/desktop/src-tauri/` of the cmdr repo (the only known
     consumer today) — if a `_ =>` fallback handles it, bump minor; if not, bump minor regardless and call it out
     in the changelog.
   - When the **minor** changes, also bump both `smb2 = "X.Y"` install snippets in `crates/smb2/README.md`, the plain
     one and the smol one (they pin major.minor, so patch releases don't touch them). Stale here is what shipped
     `smb2 = "0.2"` long after the crate reached 0.11.
   - Bump the CLI's `smb2 = { version = "X.Y.Z", path = "../smb2" }` to match. A stale number there fails
     `cargo publish` (crates.io has no such version yet) rather than shipping a CLI built against a library nobody
     can install.
2. **Update `CHANGELOG.md`** — replace `[Unreleased]` with the new version + ISO date. Keep the keep-a-changelog
   sections (`Added`, `Changed`, `Fixed`, `Notes`). Lead with **Breaking** entries when present.
3. **Update `crates/smb2/fuzz/Cargo.lock`, `benchmarks/read-ahead/Cargo.lock`, and `benchmarks/smb-listing/Cargo.lock`**
   so all three see the new version (`grep -l 'name = "smb2"' benchmarks/*/Cargo.lock` finds any newcomer). Edit the
   `version` line under `name = "smb2"` by hand, then confirm the lockfile still resolves:
   ```bash
   (cd crates/smb2/fuzz && cargo metadata --locked --format-version 1 >/dev/null)
   (cd benchmarks/read-ahead && cargo metadata --locked --format-version 1 >/dev/null)
   (cd benchmarks/smb-listing && cargo metadata --locked --format-version 1 >/dev/null)
   ```
   ❌ Don't use `cargo update -p smb2` there: in the fuzz crate it also moves smb2's own dependencies (seen
   2026-09-23: `tokio`, `wasip2`, and nine others), which is the weekly lock file maintenance PR's job, not a
   release's.
   Commit them alongside `Cargo.lock`.
4. **Run the full check suite**. Every gate must be green — there's no "we'll fix it in a patch" once the version
   ships.
   ```bash
   just check-all          # fmt, clippy, unit tests, doc, MSRV, audit, deny
   just check-live         # the release gate: Docker, consumer, and CLI e2e suites (~1.5 min, Docker only)
   just check-live-nas     # optional: + real NAS (scratch share) and Pi tests, if your .env is set up
   ```
5. **Commit and tag**. Use the `Release X.Y.Z — <one-line summary>` title style established by previous releases.
   Tag the workspace release with the **library** version, since that's the contract consumers track; a CLI-only
   release tags `smb2-cli-vA.B.C` instead. When the CLI version moved too (the usual case), tag it as well, since
   that tag is what builds the binaries (see "Prebuilt CLI binaries" below).
   ```bash
   git commit -m "Release vX.Y.Z — <summary>"
   git tag vX.Y.Z
   git tag smb2-cli-vA.B.C
   ```
   Commit *before* the dry run: `cargo publish --dry-run` refuses a dirty tree, and the point of the dry run is to
   verify exactly the tree you're about to publish. If it turns up a problem, amend the release commit and re-run.
6. **Dry-run the package** to catch packaging issues without uploading:
   ```bash
   just release-dry
   ```
   Read the file lists it prints. If anything sensitive or unexpected slipped in, fix the crate's `exclude` list
   and re-run.

   This fully dry-runs the library, then only prints the CLI's would-be file list. It can't fully dry-run the CLI
   yet: `cargo publish --dry-run -p smb2-cli` resolves `smb2 = "X.Y.Z"` against crates.io, and the new library
   version is still local. The CLI gets its full dry run in step 8, once the library is up.
7. **Wait for green CI on the release commit**, on every platform. Publishing can't be undone, and the local gates only
   cover this Mac. CI runs on pull requests and on `main`, so push the commit as a branch (no tags yet) and open a PR:
   ```bash
   git push origin HEAD:refs/heads/release-X.Y.Z
   gh pr create --base main --head release-X.Y.Z --title "Release X.Y.Z" --body "CI for the release commit"
   gh pr checks release-X.Y.Z --watch
   ```
   - Check that the green run is for the commit you're about to publish (`git rev-parse HEAD`). An amend or a rebase
     makes a new commit, which needs its own run (and the tags recreated).
   - The branch has to sit on top of the current `main`, since a PR run tests the merge of the two.
   - A job that was cancelled without starting (GitHub runs short of macOS arm64 runners) isn't green: rerun it with
     `gh run rerun <run-id> --failed`.
8. **Publish in order** — library first, CLI second, since the CLI's dep resolves against the published library:
   ```bash
   cargo publish -p smb2
   # Wait ~30 seconds for the crates.io index to update, then:
   just release-dry-cli
   just release-publish-cli
   ```
   Use the two recipes for the CLI: a plain `cargo publish -p smb2-cli` fails with "version X.Y.Z is too new", because
   `.cargo/config.toml` refuses crates younger than three days, our own library included. The recipes set
   `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` for that one command each; ❌ don't export it in your shell. It lifts
   the window for every crate, so the dry run fails if the packaged `Cargo.lock` holds a version the committed one
   doesn't. `just release-publish-cli` runs the dry run again first, so it stops there too.

   This is **irreversible** — crates.io versions are immutable. If something is wrong, the recourse is `cargo yank`
   plus a follow-up patch release, not a re-upload. See *Yanking a bad release* below.
9. **Push** the commit to `main`, then the tags (`smb2-cli-vA.B.C` starts the binary builds), and delete the release
   branch:
   ```bash
   git push origin HEAD:main && git push origin vX.Y.Z smb2-cli-vA.B.C
   git push origin --delete release-X.Y.Z
   ```
10. **Verify** the published artifacts:
    - https://crates.io/crates/smb2 and https://crates.io/crates/smb2-cli — confirm the version, description, and
      links render correctly
    - https://docs.rs/smb2/X.Y.Z — confirm the build succeeded and the doc example for `ErrorKind` renders
    - Install it in a throwaway project: `cargo new /tmp/smb2-verify && cd /tmp/smb2-verify && cargo add smb2@X.Y.Z &&
      cargo build`. A green build here is the strongest signal that the published package is intact.
      - Keep it outside this repo: `.cargo/config.toml` applies to every directory below it. In `/tmp` the new version
        installs as is, unless your own cargo config or `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` sets an age limit too.
      - If cargo says "version X.Y.Z is too new", put `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` in front of both
        cargo commands. It lifts the limit for every crate, so use it for the throwaway project only.

## Troubleshooting

### Pre-release tests failed, need to fix and re-tag

If you've tagged but not yet published, the tag is just a local marker — no external state to clean up.

```bash
git tag -d vX.Y.Z              # delete local tag
# ... fix and commit the fix on top of the release commit, or amend ...
git tag vX.Y.Z                 # recreate
```

If you've already pushed the tag but not published:

```bash
git tag -d vX.Y.Z
git push origin :refs/tags/vX.Y.Z   # delete remote tag
# ... fix, commit, recreate tag, push ...
```

Don't `--amend` once the tag is on `origin` — make a new commit and re-tag instead, so the tagged commit is the one
that actually shipped (no rebase confusion later).

### `cargo publish` rejected the upload

- **"crate version X.Y.Z is already uploaded"**: you've already published. Bump to X.Y.Z+1 and try again — crates.io
  versions are immutable, you can never re-upload the same one.
- **"failed to verify package tarball"**: usually a transient network hiccup. Retry. If it persists, run
  `cargo publish --dry-run` and inspect; sometimes a missing license file or out-of-tree symlink is the cause.
- **Rate-limited (429)**: crates.io throttles new-version publishes per crate. Wait 10–15 minutes and retry.

### Yanking a bad release

If the release built and published but is broken (panic, severe bug, accidentally-shipped private API):

```bash
cargo yank --version X.Y.Z
```

Yanking does **not** delete the version — existing `Cargo.lock`s still resolve it — but it stops new resolutions from
picking it up. Cut a patch release (`X.Y.Z+1`) with the fix as soon as possible. To un-yank later if you mistakenly
yanked a good release: `cargo yank --version X.Y.Z --undo`.

### Publishing from a dirty tree

`cargo publish` will refuse if the tree has uncommitted changes (the `--allow-dirty` override exists, **don't use
it** — the published artifact must match a committed, tagged state so future-you can `git checkout vX.Y.Z` and
reproduce the release exactly). Commit (or stash *deliberately*) before retrying.

### Docs.rs build failed

Docs.rs builds on a clean Linux container with the latest stable Rust. If the build failed, the most common causes:

- A `cfg(target_os = "macos")` block that breaks compilation on Linux without `#[cfg(...)]` guards on its callers
- A doctest that depends on a feature flag not enabled in the default `[package.metadata.docs.rs]` config
- A doc link to an item that's been renamed since publication

Click "Build log" on the docs.rs failed-build page, fix the issue, cut a patch release.

### `crates/smb2/fuzz/Cargo.lock` left at the old version after release

Mostly cosmetic, but it's noise on every subsequent fuzz run. The fix is the same as step 3: edit the `version` line
under `name = "smb2"` by hand, confirm with `cargo metadata --locked`, and commit. Worth doing as a follow-up commit
rather than re-tagging.

## CLI-only patch flow

If only the CLI changes:

1. Bump `crates/smb2-cli/Cargo.toml`'s own `version` only.
2. `just check-all` (this refreshes `Cargo.lock`).
3. Commit and tag as `smb2-cli-vA.B.C`. Commit before the dry run, which refuses a dirty tree.
4. `just release-dry-cli`. The library version it depends on is already published, so the full dry run works here.
5. Wait for green CI on the release commit (step 7 above).
6. `just release-publish-cli`, then push the commit and the tag.

## Prebuilt CLI binaries (dist)

Pushing an `smb2-cli-vA.B.C` tag runs `.github/workflows/smb2-cli-release.yml`, generated by [dist](https://github.com/axodotdev/cargo-dist) (cargo-dist) from `dist-workspace.toml`. It builds `smb2` for macOS (arm64, x86_64), Linux (arm64, x86_64), and Windows (x86_64), creates the GitHub Release with the archives and the shell/PowerShell installers, then pushes `Formula/smb2.rb` to [vdavid/homebrew-tap](https://github.com/vdavid/homebrew-tap), so `brew install vdavid/tap/smb2` picks it up. Nothing to do per release beyond pushing the tag. mtp-rs has the same setup.

- **Release notes** carry install instructions only, no changelog section. That's on purpose: dist matches the release version against changelog headings, the root changelog heads releases with the lib version, and CLI versions collide with old lib ones (CLI 0.4.x would match lib 0.4.x from 2026-04). `crates/smb2-cli/CHANGELOG.md` is a stub with no version headings, which dist prefers over the root file, so it adds nothing. To put real notes on a release, edit it afterwards with `gh release edit`.
- **Lib-only `vX.Y.Z` tags don't trigger it** (`tag-namespace = "smb2-cli"`): the lib has no binary.
- **`precise-builds = true`** builds only `smb2-cli`. dist's default `--workspace` build would also compile anything else that joins the workspace, like a benchmark with a C dependency (that's what broke mtp-rs's first run).
- **The tap push uses an SSH deploy key**, not a token: the `HOMEBREW_TAP_DEPLOY_KEY` repo secret holds the private half, and the public half is a write-enabled deploy key on the tap repo. That's why the publish job is the custom `.github/workflows/publish-homebrew-formula.yml` (dist's built-in one wants a `HOMEBREW_TAP_TOKEN` PAT). To rotate, generate a new ed25519 key, replace the deploy key on the tap, and `gh secret set HOMEBREW_TAP_DEPLOY_KEY`.
- **Changing the config**: edit `dist-workspace.toml`, then run `dist generate` (same dist version as `cargo-dist-version`) and commit the regenerated workflow. Don't hand-edit `smb2-cli-release.yml`: its `plan` job fails when the workflow doesn't match what dist would generate. The workflow also runs `dist plan` on every PR, which catches a broken config early.
- **Bumping dist** itself: change `cargo-dist-version`, re-run `dist generate` with that version.

## Previous releases

See [CHANGELOG.md](../CHANGELOG.md) for the full history. Git tags (`v0.7.0`, `v0.7.1`, …) mark each library release
commit. CLI-only releases use the `smb2-cli-v*` prefix.
