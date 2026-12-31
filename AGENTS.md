# Adwardo

## Changesets

Every change that affects a release artifact must include a changeset. This includes
the Adwardo binary, the embedded dashboard, Docker images and files shipped with a release.
Build, dependency and packaging changes count when they affect what users receive.

Run `pnpm changeset` at the repository root, select `adwardo` and commit the generated
`.changeset/*.md` file with the change. Describe the impact on users and any upgrade steps.
See the [changeset guide](.changeset/README.md) for version selection.

Changes that leave all release artifacts untouched, such as documentation-only edits
or test-only changes, can skip the changeset.
