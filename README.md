# leakcheck

Scan a folder for leaked API keys and secrets before you `git push`. Pure Python, no dependencies, offline. Secrets are masked in the output so the report itself does not leak them.

```
$ python -m leakcheck .
./config.py:4: aws-access-key: AKIA************MPLE
1 potential secret(s) found.
```

Exit code is 1 when anything is found, so it works as a pre-commit or CI step:

```
python -m leakcheck . || exit 1
```

Exit codes: `0` nothing found, `1` something found, `2` the path does not exist or cannot be read. Errors go to stderr as one `leakcheck:` line, never a traceback.

Pass a folder or a single file. `--quiet` prints only the summary line, which is handy in a hook. Piping into `head` or `grep -q` is safe.

Detects AWS keys, GitHub tokens, OpenAI-style `sk-` keys, Slack tokens, Google API keys, Stripe live keys, PEM private keys, and generic `password = "..."` assignments. Skips `.git`, `node_modules`, virtualenvs, `dist`, `build`, binaries and files over 1 MB; a file it skips for size or permissions is named on stderr so a clean report cannot hide an unscanned file. Files are read as UTF-8 with a leading BOM stripped, and invalid bytes are ignored instead of aborting the scan. Patterns are in one dict at the top of `leakcheck.py`.

It is a regex scanner: it will miss some secrets and flag some false positives. If a real secret was ever committed, rotate it.

## Install

```
pip install episodely-leakcheck
```

Or copy `leakcheck.py` into your project, it has no dependencies.

## Test

```
python -m pytest
```

MIT licensed.
