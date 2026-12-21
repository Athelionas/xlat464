---
name: release
description: Prepare and publish a release of xlat464 - version number, changelog and release notes, the checks before tagging, the tag, and the package definition for the AUR. Use when asked to release, tag or publish a version, or to write release notes.
---

# Releasing

A release is the tag `v<version>` on `main`. The repository forbids moving
or deleting tags and rewriting `main`: **a pushed tag is permanent**, and a
mistake in it can only be followed by another version. Everything that can
fail is therefore done before the tag, and each push needs the maintainer's
explicit confirmation.

## 1. Version

The version is `version` in the workspace `Cargo.toml`. Below 1.0:

- **patch** (0.1.0 → 0.1.1): fixes that change no documented behaviour;
- **minor** (0.1.0 → 0.2.0): anything an operator can notice, such as
  behaviour, configuration keys, counters, units, or what the package
  installs.

Change it in three places, in one commit with the changelog:

```sh
sed -i 's/^version = ".*"/version = "X.Y.Z"/' Cargo.toml   # [workspace.package]
cargo build --release                                       # updates Cargo.lock
grep -n 'clone --branch v' README.md                        # the tag in the example
```

## 2. Changelog and release notes

`CHANGELOG.md` holds the notes of every release, newest first. Changes are
collected under `## Unreleased` as they are made; a release renames that
section to `## X.Y.Z` and leaves an empty `## Unreleased` above it. The
section of a release is also the message of its tag, so write it once.

Complete it from the commits since the previous tag, which may hold changes
nobody noted:

```sh
git log --reverse --format='%h %s%n%b' v<previous>..HEAD
git diff --stat v<previous>..HEAD -- README.md dist packaging xlat464-common/src/maps.rs
```

Write for an operator who runs the previous release, not for a developer:

- **Group** entries under `Changed`, `Added`, `Fixed`, `Removed`, in that
  order, leaving out empty groups. Put what needs action on upgrade first,
  under `Upgrade notes`: a renamed key, a changed default, a unit that must
  be restarted, a rule the firewall now needs.
- **Say what is observable:** the behaviour, the configuration key, the
  counter by its name in `status`, the limitation that was added or removed.
  One or two sentences each, complete ones.
- **Leave out** refactoring, test and harness changes, and documentation
  edits, unless they change how the package is built or what a packager
  needs.
- **Check every entry** against the README: a behaviour the notes announce
  must be documented there, and a limitation they remove must be gone from
  it.
- Documentation addresses only, as everywhere in the repository, and no
  names of people, hosts or networks.

## 3. Checks before the tag

On the commit that will be tagged, with a clean working tree, in this order;
stop at the first failure:

```sh
cargo fmt --all --check
cargo build --release 2>&1 | grep -E '^(error|warning)' -A8
tools/bpf-stack-depth.py
cargo test
cargo clippy -p xlat464 -p xlat464-common --all-targets
timeout 1500 harness/run.sh e2e ours                # every test must pass
(cd packaging/arch && makepkg -d -f)                # the package, from the commit
timeout 1500 harness/run.sh run /work/harness/guest/package.sh
timeout 420 harness/run.sh units
```

- The README's test table and its number of tests must match
  `harness/out/e2e-results.md`.
- If the data path changed since the previous release, run the `benchmark`
  skill against a build of that release and update the README table.
- A check that was not run is named in the report to the maintainer; do not
  tag over it silently.

## 4. Tag and publish

Ask before each push, naming the commit and the tag.

```sh
git push origin main
# The tag message: the release's section of CHANGELOG.md, without its heading.
git tag -a vX.Y.Z -F notes.txt
git show vX.Y.Z --stat | head -20          # last look: the right commit, the right notes
git push origin vX.Y.Z
```

`notes.txt` is a scratch file outside the repository. A tag that exists only
locally can still be deleted and made again (`git tag -d`); after the push
it cannot.

## 5. After the tag

Build the release the way the README tells users to, from a fresh clone in
a scratch directory:

```sh
git clone --branch vX.Y.Z <repository URL> && cd xlat464
packaging/aur.sh <repository URL>
(cd packaging/aur && makepkg -d -f)        # version X.Y.Z-1, tests and stack check pass
```

The pushed tag starts the workflow `.github/workflows/release.yml`, which
builds the downloadable files in a fresh container (`packaging/ci.sh`),
signs them with an artifact attestation and publishes the release with the
changelog's section as its description (`packaging/release-notes.sh`).
Check its result, which takes about ten minutes:

```sh
packaging/binaries.sh <repository URL>     # needs bubblewrap; writes packaging/binaries
cat packaging/binaries/SHA256SUMS          # the archive's line must equal the published one
gh attestation verify <downloaded file> --repo <owner>/<name>
```

The archive is reproducible, the package is not (it records its build
date): compare the archive. If the workflow failed, fix it on `main` and
start it there by hand ("Run workflow"): it then releases the tag of the
version in `main`'s `Cargo.toml`, with `main`'s scripts. Its `version`
input builds an earlier release instead, with the package definition of
that tag, and does not mark it as the latest. The workflow's
actions are pinned to commits; update the pins deliberately, from the
actions' own repositories.

Never publish a package built by plain `makepkg` on a development machine:
its `.BUILDINFO` lists every package installed there.

`packaging/aur` then holds the files of the AUR package (`PKGBUILD`,
`.SRCINFO`, `xlat464.install`). Publishing them is the maintainer's step:
it needs their AUR account. Copy the three files into the clone of the AUR
package's repository, commit and push there, after confirmation.

If the release build fails although the checks passed, the cause is in what
differs: the source comes from the published tag, and the version has no
commit suffix. Fix it on `main` and release the next patch version.
