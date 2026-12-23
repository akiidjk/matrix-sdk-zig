# Release Procedure

`matrix-sdk-zig` is a Zig library package consumed via `build.zig.zon` / `zig fetch`. Releases are automated with GoReleaser and GitHub Actions (`.github/workflows/release.yml`), publishing the source tarball, `checksums.txt`, changelog, and `zig fetch --save` snippet. The release notes are the section of that version in `CHANGELOG.md`.

## Prerequisites

- Clean `main` branch with green CI (including the crypto and Synapse integration suites).
- `zig` matching `minimum_zig_version` / CI version (`0.17.1`).
- `goreleaser` v2 installed locally for optional dry-runs.

## Step-by-Step Release

1. **Choose the version** following SemVer (e.g. `1.1.0` or `1.1.0-rc.1`). Pre-release tags (containing `-`) are automatically marked as GitHub pre-releases.
2. **Update version metadata**:
   - Set `.version = "<VERSION>"` in `build.zig.zon`.
   - Move `Unreleased` notes under `## [v<VERSION>] - YYYY-MM-DD` in `CHANGELOG.md`.
3. **Verify locally**:
   ```sh
   zig build ci
   zig build ci -Doptimize=ReleaseSafe
   zig build ci -Dcrypto=true
   zig build test-integration
   zig build test-integration-crypto -Dcrypto=true
   goreleaser check
   goreleaser release --snapshot --clean
   ```
   Inspect `dist/` to confirm the source archive and `checksums.txt` are generated cleanly.
4. **Commit and merge** to `main`:
   ```sh
   git commit -m "chore(release): prepare v<VERSION>"
   ```
5. **Tag and push** (triggers `.github/workflows/release.yml`):
   ```sh
   git tag -a v<VERSION> -m "Release v<VERSION>"
   git push origin main v<VERSION>
   ```
   The workflow verifies that the tag matches `build.zig.zon`, runs the complete [CI workflow](../.github/workflows/ci.yml) on every platform, including the crypto and Synapse integration suites, and publishes the GitHub Release via GoReleaser.
6. **Post-release verification**:
   - Confirm the source archive, `checksums.txt`, and `zig fetch --save` snippet on the GitHub Release page.
   - Update downstream consumers (such as `zatrix`) with `zig fetch --save`.

## Dry-Run in CI

Trigger the **Release** workflow manually (`workflow_dispatch`) from GitHub Actions to run a full snapshot validation without publishing a release.

## Rollback

Never overwrite a published tag that downstream `build.zig.zon` hashes may already reference. Fix the issue on `main` and publish a new patch release.
