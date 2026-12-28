# Contributing to seetact

Thank you for taking the time. The working rules of the repository are in [`docs/development.md`](docs/development.md).

## Issues
Bug reports, integration requests and questions are welcome as [issues](https://github.com/mmesenasco/seetact/issues/new/choose). Use the templates: they ask for what is needed to reproduce a problem (version, deployment, the source involved).

- **Security problems are never issues.** Report them privately as described in [`SECURITY.md`](SECURITY.md).
- **Never paste real logs, addresses or tokens.** Replace public addresses with documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and redact usernames.

## Pull requests
1. **Sign the CLA.** Every contribution needs the [Contributor License Agreement](CLA.md), signed once. On your first pull request a bot asks you to sign it with your GitHub account; the check turns green once you have. The CLA lets the project stay dual-licensed (AGPL-3.0 and a commercial licence, ADR 0024); you keep the copyright in your work.
2. **Open an issue first** for anything larger than a fix, so we can agree on the approach before you write code. Structural decisions live in [`docs/adr/`](docs/adr/README.md); a change that goes against an accepted ADR needs a new ADR first.
3. **One change per pull request,** on a branch named `feat/…`, `fix/…`, `docs/…` or `chore/…`.
4. **Tests with the change.** No feature or fix is complete without tests.
5. **Run the checks locally** before you push:
   ```bash
   uv venv -p 3.13 .venv && uv pip install -p .venv/bin/python -e ".[dev]"
   .venv/bin/ruff format --check src tests scripts
   .venv/bin/ruff check src tests scripts
   .venv/bin/mypy
   .venv/bin/pytest -q -n auto
   ```
6. **Add a changelog fragment** in `changes/` (see [`changes/README.md`](changes/README.md)) instead of editing `CHANGELOG.md`.
7. **Keep the docs in step:** user docs, `config.example.yaml` and the integration guides change in the same pull request as the code.

## Rules that reviews enforce
- **Licences of dependencies:** only MIT, BSD or Apache-2.0 in shipped code, never GPL or AGPL code (ADR 0010). Ask in the issue before adding a dependency.
- **Every new source file** starts with the two SPDX lines (`SPDX-FileCopyrightText` and `SPDX-License-Identifier: AGPL-3.0-only`); `tests/test_licence_headers.py` checks it.
- **Ingested data is hostile:** validate it, cap its size, never evaluate it or pass it to a shell.
- **Personal data:** addresses and usernames follow the retention and pseudonymisation rules of ADR 0012.
- **No compliance promises:** describe workflows, never outcomes such as "NIS2 compliant" (ADR 0016).
- **User-facing text** is in English, translation-ready, and calls the product "seetact"; "Teufelsberg" is the codename and stays only in technical identifiers.

## Code of conduct
Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
