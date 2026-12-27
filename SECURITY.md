# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. Don't
open a public issue for them.

Include the version (`takehome-preflight --version`), what you ran and what
happened. If a sample repo is needed to reproduce it, **defang it first**:
replace commands with `echo DEFANGED` and URLs with the reserved
`.invalid` domain. Never send live malware.

## Supported versions

Only the latest release gets fixes.

## Scope

In scope:

- The scanner executing, importing or installing anything from the folder it
  scans, or making any network request.
- Crafted input that crashes or hangs the scanner (for example a regular
  expression that takes far too long), or that makes it skip or cut
  something without listing it.
- Report output (evidence, file names, any text taken from the scanned
  folder) that a crafted file can use to inject terminal escape sequences or
  hide text from the reader.
- A file or command that a row of the table in `docs/what-it-knows.md` covers and the report
  doesn't list, and any edit that takes an item away other than those in
  `docs/usage.md`.

Out of scope (open a normal issue or pull request instead):

- Formats that aren't in the table.
- What `docs/misses.md` lists.
