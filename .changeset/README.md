# Adwardo changesets

The first release uses one short note in `.changeset/initial-release.md`. While it
is pending, skip individual changesets.

## Subsequent releases

Adwardo ships one binary. Choose `adwardo` for changes to any Rust crate or the dashboard.
From the repository root, use Node.js 24 and the pnpm version in [package.json](../package.json).

```sh
pnpm install --frozen-lockfile
pnpm changeset
pnpm changeset status --verbose
```

Choose `patch` for fixes, `minor` for new features or `major` for breaking changes.
Describe the user-visible effect and any action needed after upgrading.
Commit the generated `.changeset/*.md` file with your change.
Include a changeset whenever a change affects a release artifact, including Docker
images and packaged files. See [AGENTS.md](../AGENTS.md) for the policy.

## Preparing a version

After checks pass on `main`, [CI](../.github/workflows/ci.yml) runs `pnpm changesets-version`
when changesets are pending. It updates one PR with the root `CHANGELOG.md`,
`package.json`, `Cargo.toml`, `Cargo.lock` and the version label in the [Dockerfile](../Dockerfile).
All three crates inherit the workspace version.
To preview the PR locally, run the same command in a disposable checkout.
It consumes the pending notes and runs [the version sync script](../scripts/sync-version.py)
with Python 3.11 or newer.

Maintainers configure `CHANGESETS_TOKEN` as an Actions secret for a bot with read and write
access to this repository’s contents and pull requests. Only the version PR step uses it.
Merging that PR leaves [publication](../README.md#checks-and-container-releases) to a separate GitHub release.
