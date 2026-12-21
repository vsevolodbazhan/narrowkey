# Releases

This guide explains how versions, releases, and PyPI publication work.

## Versions

Narrowkey uses [semantic versions](https://semver.org/). The `version` field in `pyproject.toml` is the only source of the version. `narrowkey version` reads it from the installed package metadata.

Do not change the version manually. [release-please](https://github.com/googleapis/release-please) calculates the next version from the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) on `main`:

| Commit | Change before 1.0 | Change from 1.0 |
|---|---|---|
| `fix:` or `perf:` | Patch | Patch |
| `feat:` | Minor | Minor |
| `!` or `BREAKING CHANGE:` | Minor | Major |

Other types, for example `docs:`, `ci:`, and `test:`, do not start a release.

## Release a version

1. Merge your changes to `main`.
2. The release workflow opens or updates a release pull request. This pull request sets the new version in `pyproject.toml` and `uv.lock`. It also adds the changes to `CHANGELOG.md`.
3. Examine the pull request. To release, merge it.
4. The workflow tags the merge commit, for example `v0.2.0`, and creates a GitHub release.
5. The workflow runs the commit checks on the tag. Then it builds the wheel and the source distribution, and does a smoke test of the wheel.
6. The workflow publishes the distributions to PyPI and attaches them to the GitHub release.

To release a specific version, add this footer to a commit on `main`:

```text
Release-As: 1.0.0
```

## One-time setup

Do these steps one time, before the first release:

1. On PyPI, add a [pending trusted publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for the `narrowkey` project. Use owner `vsevolodbazhan`, repository `narrowkey`, workflow `release.yml`, and environment `pypi`.
2. On GitHub, create the `pypi` environment. Limit its deployments to the `main` branch, because the release workflow runs on `main`. To approve each publication manually, add a reviewer.
3. On GitHub, open **Settings > Actions > General** and select **Allow GitHub Actions to create and approve pull requests**.

The workflow keeps no PyPI token. PyPI accepts the GitHub OIDC token of the `publish` job only.

## Limits

GitHub does not start workflows for a pull request that the default `GITHUB_TOKEN` creates. Thus CI does not run on the release pull request. The release workflow runs the commit checks again before it builds. To run CI on the release pull request, give release-please a GitHub App token.
