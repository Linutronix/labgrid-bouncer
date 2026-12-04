# Making a release

For the person who tags and publishes a release. The workflow is
`.github/workflows/release.yml`; it builds and checks the files and
creates a draft release, and a person publishes the draft.

## Once per repository

Set the repository variable `DEB_MAINTAINER` to the debs' maintainer,
`Name <address>` (Settings, Secrets and variables, Actions,
Variables), or:

```
gh variable set DEB_MAINTAINER --body 'Name <address>'
```

Without it the workflow stops at its first step and names the
setting.

## Tag and push

Tag a commit of `main` whose `ci.yml` and `integration.yml` runs are
green and whose `CHANGELOG.md` has an entry for the version. The
release workflow does not look for known vulnerabilities; `ci.yml`
does, so run `ci.yml` again on that commit if its last run is more
than a day or two old. Then tag and push:

```
git tag -a v0.1.0 -m 'labgrid-bouncer 0.1.0'
git push origin v0.1.0
```

A tag `vX.Y.Z` makes a release; `vX.Y.Z-PRE` (such as `v0.1.0-rc.1`)
makes a pre-release, whose deb version sorts before `X.Y.Z`'s: the
tag `v0.1.0-rc.1` gives `0.1.0~rc.1-1`, in a file named
`labgrid-bouncer_0.1.0-rc.1-1_ARCH.deb` because GitHub does not keep
`~` in file names. `make version` prints the versions a checkout
gives.

## What the workflow checks

The `build` job, with read access only:

- the tag has the form `vX.Y.Z` or `vX.Y.Z-PRE` and points at the
  checked-out commit;
- `make check` passes;
- `make release` twice, the second time with an empty build cache,
  gives byte-identical files;
- `SHA256SUMS` matches the files, and the files are exactly the three
  binaries, the three debs, the licence texts and `SHA256SUMS` under
  the names
  [Install on one host](install.md) states;
- the amd64 binary reports the tag as its version, and every deb has
  the expected Version and `DEB_MAINTAINER` as Maintainer;
- lintian, with pedantic and experimental tags, reports nothing.

The `draft` job, the only one with write access, then checks the
files against `SHA256SUMS` again, refuses when a release or draft for
the tag exists, creates the draft (marked as pre-release for a
`-PRE` tag) and checks that the draft's file names are the ones
`SHA256SUMS` lists.

## Inspect and publish the draft

```
gh release view v0.1.0
mkdir check && cd check
gh release download v0.1.0
sha256sum -c SHA256SUMS
```

Install a deb or a binary on a disposable machine if the release
warrants it. Replace the draft's notes with the version's
`CHANGELOG.md` entry if wanted, on the releases page or with
`gh release edit v0.1.0 --notes-file FILE`. Then publish:

```
gh release edit v0.1.0 --draft=false --latest
```

A pre-release is published without `--latest`.

## When a draft already exists

The `draft` job fails when a release or draft for the tag is there,
for example after a re-run. If the draft is not wanted, delete it
(the tag stays) and re-run the failed job:

```
gh release delete v0.1.0 --yes
gh run rerun RUN_ID --failed
```

Never move a tag once its release is published; make a new version
instead. A tag pushed by mistake, with no published release, can be
deleted with `git push origin :refs/tags/v0.1.0` and
`git tag -d v0.1.0` after its draft is deleted.

## Build without releasing

Run the workflow by hand (Actions, release, Run workflow, or
`gh workflow run release.yml -f maintainer='Name <address>'`): the
`build` job runs on the chosen branch and keeps the files as run
artefacts; no release or draft is created.

Locally, `make release DEB_MAINTAINER="Name <address>"` builds the
same files into `dist/` from a full git checkout (not a shallow
clone). It needs Go 1.21 or later with network access for the
toolchain `go.mod` names, `dpkg-deb`, `gzip` and `sha256sum`.
`make release-bin` builds the binaries without the debs.
