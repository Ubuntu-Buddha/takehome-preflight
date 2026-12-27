# Reading the report

Example output, from a test fixture whose task hides its command behind 200 blanks:

```
takehome-preflight 0.1.0: looked at 2 entries (1 read as text) in ./takehome (nothing was
executed)

RUNS BY ITSELF (2)
  1. When you open the folder in VS Code, Cursor or another editor built on it:
     .vscode/tasks.json:12  echo ok <...200 blank chars...> && echo DEFANGED
     programs: echo
     MARK TP104: Text hidden behind a long run of blanks in .vscode/tasks.json, line 8
     MARK TP102: The task hides its terminal in .vscode/tasks.json, line 12
  2. When you open the folder in VS Code, Cursor or another editor built on it:
     .vscode/tasks.json:12  echo DEFANGED
     programs: echo
     MARK TP104: Text hidden behind a long run of blanks in .vscode/tasks.json, line 8
     MARK TP102: The task hides its terminal in .vscode/tasks.json, line 12

READ THIS YOURSELF (0)
  Nothing was set aside for you to read. That doesn't prove nothing else runs: this tool
    knows only some ways of starting a program, so read the files listed above. The
    programs named there were not read.

NOT JUDGED
  The project's own code, and what only runs when you start it.
  - mark TP104: Text hidden behind a long run of blanks in .vscode/tasks.json, line 8
    (listed above)
      "linux": { "command": "echo ok <...200 blank chars...> && echo DEFANGED" },
  - mark TP102: The task hides its terminal in .vscode/tasks.json, line 12 (listed above)

Something that runs by itself is marked, serious or couldn't be followed. Read those items
before you open, install or start anything, or use a throwaway virtual machine.
```

1. **Runs by itself.** Each item says when it runs, where it is written, the command, the repo files it leads to
   (with the line that names each) and the programs it needs from your machine. Read those files.
2. **Read this yourself.** One item for each thing the tool noticed it couldn't read or follow, with the reason. The tool
   knows nothing more about it.
3. **Not judged.** The project's own scripts, by name, and every mark in the repo. A mark on something that runs by
   itself is also printed with that item.

`--json` holds the same in `runs_by_itself`, `read_yourself`, `not_judged` and `marks`, with every line number of a mark.

## How text from the repo is printed

Long runs of blanks are shown as a count, control characters and invisible Unicode as `\xNN` and `\uXXXX`, and
web addresses with `hxxp` and `[.]` so they can't be clicked. Passwords, tokens and keys are replaced with `***` where
the tool recognises them; it can't know every kind, so look before you paste a report somewhere. File names get
the same escapes. Line numbers count `\n` only, as git and grep do.

## When an item can change

Adding a file or a line never takes an item away and never lowers the exit code. The tests check this with
eleven kinds of padding on the repos and snippets in `tests/cases/*.txt` and on every fixture. These edits do change items, because they change what the file means:

- **Breaking a config file's syntax.** The items read from it can go; the file is then listed as not read in full.
- **Setting a key a second time.** The last one counts, as in the programs themselves; the repeat is listed.
- **Making a file longer than the size limit.** What is past the limit isn't read; the file is listed as cut.
- **Making one code line longer than 5000 characters.** Its separate items become one: the line wasn't followed.
- **Adding a file that was missing.** "Isn't in this repo" goes, and the file is followed instead.
- **Setting a shell variable or defining a name again.** The command then starts something else, or more.
- **Adding so much that a limit is reached.** Past 300 links to folders, or 40 MB read through them, later links aren't
  followed; the report says so. Past the time or memory limit the scan ends with exit code 3 and prints what it had found.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Nothing in [the table](what-it-knows.md) runs by itself here. That is not "clean": the project's own code isn't judged, and the table isn't complete |
| 1 | Something runs by itself, and it is listed with the files it starts |
| 2 | Something that runs by itself carries a mark, couldn't be followed or read in full, or is serious by itself (it skips a question, or loads or redirects something without showing it) |
| 3 | Not finished: a bad path or arguments, the time or memory limit was reached (what was found so far is still printed), or the report couldn't be written out |

A **mark** is a pattern worth a look, such as a download that is run in one command. A mark on something
that runs by itself, or on a file it starts, makes the exit code 2. A mark anywhere else is printed under
"Not judged" and leaves the exit code as it is, so **exit code 0 or 1 can still come with marks: read them**.
A mark never lowers or hides anything.

## Options

- `--json` machine-readable output
- `--include-node-modules` also scan a committed `node_modules/` (otherwise the folder is listed as not read)
- `--max-file-size-kb N` read at most N KB of each file (default 2000); a longer file is listed as not read in full
- `--time-limit SECONDS` stop a scan that takes longer than this (default 300) and exit 3
- `--no-color` plain output (also honours `NO_COLOR`)
- `--list-triggers` print the table and the list of marks, then exit
- `--version` print the version and exit

From Python, call `takehome_preflight.scan(path, time_limit=300)`. It has the same limits, and
`exit_code()` on the report it returns gives the codes above.

No option, comment or file silences anything, and no settings are read from the scanned folder: the
folder is the thing under suspicion, and a repo could ship its own suppressions.

## Running it without installing

You can run it from a checkout with nothing installed:

```bash
git clone https://github.com/Ubuntu-Buddha/takehome-preflight
cd takehome-preflight
python3 -m takehome_preflight /path/to/unpacked-takehome
```

Run `python3 -m` from the checkout, never from inside the folder you are
scanning: `-m` imports from the current folder first, so a take-home could ship
its own `takehome_preflight/` and have it run instead. The installed
`takehome-preflight` command doesn't have this problem.
