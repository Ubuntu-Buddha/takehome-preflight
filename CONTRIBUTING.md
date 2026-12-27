# Contributing

Thanks for helping. New rows for the table from real cases are especially welcome.

## Run the tests

```bash
python3 -m unittest -v
```

Python 3.10 or newer. No install step, no network. Python 3.10 reached its
upstream end of life on 2026-10-01, but it is still the system `python3` on
Ubuntu 22.04 LTS, so it stays supported.

The time limits are for an idle machine. On a slow or busy one, set `TEST_TIME_FACTOR=4`.

## Ground rules

- **Standard library only.** No runtime or test dependencies.
- **Nothing in a scanned folder ever runs.** The scanner reads bytes and text.
  It never executes, imports, installs or fetches anything.
- **Fixtures are synthetic and defanged.** Add new cases to
  `tests/fixtures.py`: commands are `echo DEFANGED`, URLs use the reserved
  `.invalid` domain, and nothing in this repo runs by itself and is
  marked (a test checks that). Never commit live payloads, real
  malware hosts, or details of the people involved.
- **A new format is a row in `takehome_preflight/table.py`**, with a fixture in
  `tests/test_table.py`. Print the table again with `--list-triggers` for `docs/what-it-knows.md`.
- **A new limit goes in `takehome_preflight/limits.py`**, with a case in
  `tests/test_limits.py`. A test fails if a limit is anywhere else.
- **Nothing may lower an item**: no new exemptions for hosts, file names or
  "ordinary" commands. `tests/test_only_up.py` checks this.
- **Behavior changes come with a test.**

For security problems, see [SECURITY.md](SECURITY.md).
