# Changelog fragments

Each pull request adds its changelog entry here as a file of its own instead of editing `CHANGELOG.md`, so open pull requests never conflict on it (ADR 0029).

- **Name:** the pull request number and a short slug, e.g. `108-history-trigger-cause.md`. If the number is not known yet, use the branch name; rename it if you like when the PR is opened.
- **Content:** one section in the style of `CHANGELOG.md`: a `### Added — …`, `### Changed — …`, `### Fixed — …` or `### Removed — …` heading, then bullet points.
- **Release:** `python scripts/changelog.py` moves every fragment under **Unreleased** in `CHANGELOG.md`, highest number first, and deletes the fragments. `--dry-run` prints the result without writing.

## Cutting a release
1. In one pull request: set `version` in `pyproject.toml` (PEP 440, e.g. `0.1.0rc4`; the only place the version is written), run `python scripts/changelog.py`, and rename **Unreleased** in `CHANGELOG.md` to the version and date.
2. After the merge, tag the merge commit: `git tag v0.1.0-rc4 && git push origin v0.1.0-rc4`.
3. Until 1.0, the release notes repeat that the `TEUFELSBERG_` variable names stop working in 1.0 (ADR 0042).
4. CI checks that the tag and `pyproject.toml` agree (`scripts/check_version.py`) before it builds and publishes the image; on a mismatch nothing is published. Fix the version, then delete and push the tag again.
5. **Deploy files and image move together.** Before tagging, check that `deploy/swarm/stack.yml` and the compose files of the tag pass every setting the image needs. Between two releases, a pull request that changes `deploy/` stays compatible with the **last published** image: a GitOps stack that follows `main` must still start with it. Keep old variable names, and pass no value the last image cannot read (an empty string where it expects a list or a URL), until the next tag. `tests/test_deploy_env.py` loads every variable the files pass, with its default, through the current settings.
6. **A release branch while a candidate is tested.** From the candidate for a release onward, `release/X.Y` holds what will ship (for 0.1: from the tag `v0.1.0-rc10`), so new features can keep landing on `main`. A fix for the candidate is a pull request against `release/X.Y`. Its changelog fragment and its tests go with it. After the merge, the same fix goes to `main` by merging `release/X.Y` into `main` in a pull request; a fix made for `main` alone never reaches the release unless it is opened against the branch too. The release itself (step 1) is a pull request against `release/X.Y`, tagged there, and merged back into `main` so its `CHANGELOG.md` and version carry on.
7. **Deploy only a published image.** Before pointing an instance at a new tag, check that the tag's CI run is green, including the `image` job: when any job fails, nothing is published, and a Swarm or Compose stack on the new tag keeps running the previous image without saying so. Rerun the failed jobs (`gh run rerun <id> --failed`) before deploying.
