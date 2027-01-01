# What this tool doesn't look for, or is known to miss

The tool lists what runs by itself, from [one table](what-it-knows.md), and the files that
starts. Everything here is outside that, or known to go wrong.

## The project's own code

It isn't judged. In `tests/cases/repos_hostile.txt`, 166 of the 238 made-up hostile repos get exit code 0, because
nothing in the table starts the harmful file. 95 of those show a mark on it; 71 show nothing. Examples:

- code that sends keys, wallets, browser data or environment variables to a server
- code that adds itself to crontab, login items, `~/.ssh/authorized_keys` or shell startup files
- reverse shells and downloads written in Python, JavaScript, Go, Rust, PHP, Java and other languages
- code rebuilt from pieces, encoded or compressed text, and `import` of a downloaded file
- a README that tells you to run a script

Secrets being sent out isn't looked for at all, not even in what runs by itself: read the listed files.

## Things that run, and aren't in the table

- install scripts of the packages your install downloads (only their addresses in the repo are looked at)
- a registry set in `.npmrc`: it gets a mark, and the exit code stays 0 if nothing else runs
- code that runs when you start, build, lint or test the project: `next.config.js`, Vite and ESLint configs, Makefiles
- CI workflows, Dockerfiles and Compose files on their own (a dev container that uses them is listed)
- `launch.json` and JetBrains run configurations without a startup task: they run when you press the button
- Jupyter notebooks, `.nvim.lua`, `uv.toml` addresses, and Claude Code's `processWrapper` setting
- Codex's `notify` and server addresses in a project's own config: its documentation says it ignores them there
- git and web addresses of dependencies in `pyproject.toml` and `setup.py` (they are listed from requirements files)
- a dependency that stands for another npm package (`npm:other-name`), and cargo's `doc.browser`
- addresses in `bun.lock` and `pnpm-workspace.yaml`, notes in a `.clinerules/` folder, and `-p` in `pytest.ini`
- editors and tools other than those named in the table, and formats that came out later

## Following

- `WORKDIR` in a Dockerfile isn't applied. A `cd` to a full path is matched to a repo folder by its last parts, and
  is an item to read as well, whether a folder matches or not.
- Setting `PATH` in an editor task's own options makes its command "can't name", even when the file is in the repo.
- An editor task that runs `npm install` is listed as that command. What the install starts is listed under "when you run
  npm install", not under opening the folder.
- A sample settings file that a setup command copies, and a local settings file that direnv loads only if it is there, are
  items to read yourself, though most are harmless.
- A file such as LICENSE or VERSION is taken as text where Python or JavaScript only opens it in one of the usual ways. Copied
  in a Dockerfile, or opened in another way, it is an item to read yourself.
- A `.sql` file handed to a database program is an item to read yourself, though most hold no commands.
- Names are followed if they stand in the file, also through variables and simple joins. A name that can mean several
  files means all of them, so a file can be listed that isn't used. Values that are put together in other ways, read
  from a file or passed in are listed as "read this yourself".
- Every file listed as started was read by the reader of its language, or it is listed under "read this yourself". That a file was
  read doesn't mean that every way to start something in it was recognised: see the next lines.
- Shell, JavaScript, TypeScript and Python are followed. A file in another language is listed, not followed.
- Bash runs a command that stands in an array index (`a[$(x)]`) or in `PS4`. That is looked for in the script's own text. A value
  that arrives from a file, the network or another program and is then used as a number isn't noticed, and neither is a `PS4` set
  in a Dockerfile or a dev container's environment.
- Which file a program reads by itself is known for some common tools (make, tox, webpack and the like), not for all.
- Ways to start a program in code are a list of known functions. A library that starts one for the caller isn't seen.
- `patch-package` and the like, which change installed packages, are named as programs. The patches aren't read.
- Files that notes for AI tools speak of are shown as "mentioned". They aren't followed, and their marks don't count.
- A name redefined in a roundabout way (monkey patching, `Proxy`, `__getattr__`) isn't noticed.
- An installed program can have the name of a harmless one. The tool prints the name, and that is all it knows.

## Settings

- Behind the readers of settings is a check on the setting's name: one from the table that no reader understood
  becomes "read this yourself". It knows only the names in the table, and it can't tell a harmless value from a harmful one.
- YAML is read by patterns, not by a full parser. Names split over lines or built from anchors are left to that check.
- Some forms are listed without proof that the tool in question accepts them: `pnpmfile` and `global-pnpmfile` in
  `.npmrc`, plugins written as plain text in `.yarnrc.yml`, `[tool.poetry] build`, hatch's metadata hook, dotted
  forms of cargo's linker flags, and Claude Code's shell prefix variable.

## Marks

- They are text patterns: they miss what is written differently, and they point at ordinary code too.
- An unusual secret (no known shape, and not next to a telling name) can appear in the report's evidence.

## Not tried

Real package managers, editors, git hosts and AI tools. The tests run on Linux, macOS and Windows with made-up
repos. When something runs is taken from
documentation, and can differ between versions.
