# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Changed

- The tool no longer tries to judge all code. It lists what runs by itself when you open a repo, install it or
  start an AI tool in it, the files that starts, and what you have to read yourself.
- Exit codes: 0 nothing in the table runs by itself, 1 something does, 2 something that does is marked, serious or
  couldn't be followed, 3 not finished.
- Findings have no severity any more. The patterns are marks: they only ever raise the exit code, and only
  on something that runs by itself.
- `--list-rules` is now `--list-triggers`. The JSON report has `runs_by_itself`, `read_yourself`, `marks` and `not_judged`.
- Pictures, archives and other binaries are searched only where they hold readable text, with the same line numbers.
  A folder with thousands of them no longer runs into the time limit.

### Added

- One table of everything that is known to run by itself, printed in docs/what-it-knows.md.
- One check at the end of following: every file listed as started was read by its language's reader, or it is listed again under
  "read this yourself". Names that can mean several files mean all of them.
- `tests/test_spellings.py`: every way to start a file, crossed with every spelling around it. It found commands inside shell
  sums and arrays, quoted `NODE_OPTIONS`, and `NODE_OPTIONS` in a dev container, all missed before.
- `NODE_OPTIONS` is listed unless every option in it is known to load nothing.
- Commands inside a shell array or any form of `${name...}`, a command that `find -exec` hands to `npx` or npm, and settings given to
  a dev container through `runArgs`. A dev container `PATH` of system folders is no longer listed, unless a mount or a build could
  put the project there.
- `$'...'` is read the way bash reads it and the way plain sh does. Quotes, brackets and broken arrays that shells read
  differently are listed under "read this yourself".
- `$"..."`, `\x{..}` and `\c\\` in `$'...'`, and `$'...'` in text that a shell reads again. `${name@P}`, a command in `PS4` and a
  command in an array index are listed under "read this yourself", and so is a program name that is another command's output
  in quotes. The last two are also found when the command is encoded, held in a variable, or reaches a sum through a loop, a
  function's arguments or `read`. Thousands of open brackets no longer slow the check down.
- A check behind the config readers: a setting named in the table that no reader understood is listed too. TOML and
  JSON are parsed; block, one-line, dotted and quoted forms are the same to it.
- Every package address is listed, not the first of each host, and included requirements files are followed.
- Files that AI notes only speak of are shown as "mentioned", and their marks don't raise the exit code.
- Every limit goes through one helper that lists what was cut.
- `docs/misses.md`: what the tool doesn't look for or is known to miss.

### Removed

- Tracking secrets through code, and the verdicts on sending them out (TP115 and TP306 are gone; TP116 is a plain pattern).
- Exemptions for well-known addresses, generated files and "routine" commands. Only the commands of Git LFS's own
  filter, and the line old husky versions put in each hook, are recognised, and only word for word. A file such as
  LICENSE or VERSION counts as text where Python or JavaScript only opens it in one of
  the usual ways.
