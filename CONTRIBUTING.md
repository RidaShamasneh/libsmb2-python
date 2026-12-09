# Contributing to libsmb2-python

Thanks for helping out. Changes are accepted through pull requests.

## Workflow

1. [Open an issue](https://github.com/RidaShamasneh/libsmb2-python/issues) first for anything bigger than a
   small fix, so we can agree on the approach before you spend time on it.
2. Fork the repository and create a branch from `master`. Use a short descriptive name
   (`fix-notify-timeout`, `add-query-security`).
3. Make your change, with tests (see below).
4. Open a pull request against `master`. Describe what changed and why, and link the issue if there is one.
5. CI runs on the PR. Fix any failures by pushing more commits to the same branch; a new push cancels the
   run still going for the previous one.
6. A maintainer reviews and merges. Expect some back-and-forth; requested changes are normal.

Please keep each PR focused on one thing. Unrelated cleanups belong in a separate PR.

## Development setup

```bash
git clone --recursive git@github.com:<your-fork>/libsmb2-python.git
cd libsmb2-python
python3 install.py --test        # checks tools, builds into .venv, runs the tests
source .venv/bin/activate
```

You need `git`, `cmake`, a C++ compiler and the Python headers (see the README for per-platform commands).
Forgot `--recursive`? Run `git submodule update --init --recursive`.

After editing `src/_libsmb2.cpp` you must rebuild (`pip install .` in the virtualenv). Edits to the Python
code in `python/libsmb2/` also need a reinstall unless you installed in editable mode.

## Tests

```bash
pytest tests/test_createctx.py                     # offline, no server needed
SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> SMB_PASSWORD=<password> pytest
```

- New behaviour needs a test; a bug fix needs a test that fails without the fix.
- Codec and decoder tests run offline. Tests that talk to a server skip themselves unless `SMB_SERVER` is set.
- CI runs the offline suite on several Python versions, and the `live-tests` workflow runs the full suite
  against a Samba server. You don't need your own server for a PR, but if you have one, run the live tests.
- If a test needs a server feature that may be missing (leases, resume keys, ...), skip it when the server
  does not support it rather than failing.

## Code guidelines

- Python code must work on every version in `pyproject.toml` (`requires-python`). Avoid syntax or stdlib
  features newer than the oldest supported version.
- Follow the style of the surrounding code. Keep comments for the *why*, not the *what*.
- Public additions (new `Session` methods, constants, create-context helpers) should be documented in the README.
- Failures should raise the existing exceptions: `OSError` subclasses with a mapped `errno`, or `SMBError`
  for raw requests.

## The libsmb2 submodule

`third_party/libsmb2` is pinned at an **unmodified** upstream release. Don't patch it in this repository.
Bugs in libsmb2 itself should be reported or fixed upstream at
[sahlberg/libsmb2](https://github.com/sahlberg/libsmb2); bumping the pinned version is a separate PR.

## Commits and pull requests

- Write commit messages in the imperative mood with a short summary line ("Fix notify timeout handling").
- Don't commit build output, virtualenvs or credentials.
- Version bumps and releases are done by the maintainers; please don't change the version in `pyproject.toml`.

## License

This project is licensed under LGPL-2.1-or-later. By submitting a pull request you agree that your
contribution is licensed under the same terms.
