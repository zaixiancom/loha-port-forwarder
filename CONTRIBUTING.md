# Contributing to LOHA Port Forwarder

Thanks for helping improve LOHA.

## Before You Start

- For small fixes, open a pull request directly.
- For larger feature work, behavior changes, or scope changes, open an issue first so we can align on direction before code lands.
- Keep pull requests focused. Small, reviewable changes move faster and are safer to merge.

## Development Setup

LOHA requires Python 3.11 or newer for development and runtime.

```bash
git clone https://github.com/zaixiancom/loha-port-forwarder.git
cd loha-port-forwarder
python3 -m pip install --require-hashes --only-binary=:all: --no-deps -r requirements/build.txt
python3 -m pip install --no-build-isolation -e .
```

The current test suite needs `git`, OpenSSH `ssh-keygen`, GnuPG `gpg`, and `dpkg-deb` 1.19.0 or newer on `PATH`: the release-verification tests sign throwaway tags and packages with keys they generate, an OpenPGP-signed tag must be rejected, and the package tests build the Debian package from `HEAD`; without `dpkg-deb` they fail rather than skip. It runs with:

```bash
./scripts/run_tests.sh
```

CI also checks the source and tests with a pinned `ruff`, and type-checks the source with a pinned `mypy` configured in `pyproject.toml`. They are development tools only; LOHA itself keeps no runtime dependencies. The pinned wheels are for CPython 3.14 on x86-64 Linux:

```bash
python3 -m pip install --require-hashes --only-binary=:all: --no-deps -r requirements/lint.txt
ruff check --no-cache
mypy --config-file pyproject.toml --cache-dir=/dev/null
```

Test results must not depend on the caller's umask. CI also runs the suite under `umask 0002` and `umask 0077`; to reproduce locally, run `(umask 0002 && ./scripts/run_tests.sh)` and `(umask 0077 && ./scripts/run_tests.sh)`. Fixtures that model protected directories or files must set explicit modes instead of relying on the default umask. These runs only find tests that depend on the environment: they cannot show that a check was not loosened, or that a test passes without checking anything. Negative tests and review cover those.

To build the Debian package from a commit, archive it and run the build script with the standard library only; it prints the path of `loha-port-forwarder_<version>_all.deb`:

```bash
BUILD_DIR=$(mktemp -d)
git archive --format=tar -o "$BUILD_DIR/source.tar" HEAD
mkdir "$BUILD_DIR/out"
python3 -I scripts/build_deb.py "$BUILD_DIR/source.tar" "$BUILD_DIR/out"
```

It needs a Python 3.11 or newer whose `tarfile` has the data extraction filter (3.11.4 and later, or a distribution backport; the script refuses to run without it) and `dpkg-deb` 1.19.0 or newer, and neither debhelper nor fakeroot. The same archive built with the same `dpkg-deb` and xz library gives the same bytes. The maintainer scripts are in `packaging/deb/`.

A test that expects a rejection must also prove the rejection happened at the intended step, for example by asserting the expected call was made or checking the specific error. Asserting only that some exception was raised can let a test pass for the wrong reason.

## Pull Request Expectations

- GitHub is the only public repository and pull-request entry.
- Base pull requests on `dev`, the public integration branch; GitHub opens new pull requests against the default branch `main`, so change the base before submitting. `main` only moves to the commit of a validated release.
- Add or update tests for user-visible behavior, validation logic, rendering changes, and install-path changes.
- Update `README.md`, or `MANUAL.md`, or `MANUAL_zh_CN.md` when install steps, operator workflows, or product boundaries change.
- Keep command-line and JSON output changes deliberate. If behavior changes, call that out clearly in the pull request.

## Commit and Review Notes

- Use clear commit messages that explain the functional change.
- If the change affects install, reload, rollback, validation, or i18n behavior, mention that explicitly in the pull request summary.
- Maintainers may ask contributors to split broad changes before review.

## Release Model

- Releases are annotated `vX.Y.Z` tags signed with the offline release key; the tag message records the version and the source-tree SHA-256. Release authorization is that signature, bound to the exact public release commit. Each release tag has a GitHub Release page with notes and two assets: the Debian package built from the tag and its signature in the namespace `loha-release-deb`.
- There is no wheel bundle, PyPI package, apt repository, or public mirror yet. Users install the verified Debian package, or from the verified tag, as described in [Release Trust and Source Builds](docs/release-trust.md) and the manuals.
- Private infrastructure tests candidates before release; it does not publish them.
- Workflow Actions are pinned to full commit SHAs. Maintainers must review their official releases and security notices regularly, update the version comments and SHAs together, and rerun the release contract tests.
- The build backend is pinned by version and wheel hash in `requirements/build.txt`. Maintainers must review its PyPI security metadata and official release notes, update `pyproject.toml` and the hashed requirement together, and rerun the full Python matrix before release.
- The development linter and type checker are pinned by version and wheel hash in `requirements/lint.txt`, with every mypy dependency listed because the install uses `--no-deps`. Maintainers must review their official release notes, update versions and hashes together, and fix any new findings in the same change.
