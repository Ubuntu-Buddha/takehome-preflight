# What it knows to run by itself

This is the whole table. The code uses the same one, and a test compares them. "Runs" means as the tools'
documentation describes it: the tests use made-up config files, not the real tools.

| When | File | What in it | Id |
|---|---|---|---|
| You open the folder in VS Code, Cursor or another editor built on it | `.vscode/tasks.json`, `*.code-workspace` | a task with runOn: folderOpen | TP101 |
| You open the folder in VS Code, Cursor or another editor built on it (tasks may then run without a question) | `.vscode/settings.json`, `.cursor/settings.json`, `.windsurf/settings.json`, `*.code-workspace` | task.allowAutomaticTasks, security.workspace.trust.* | TP105 |
| An AI agent works in the editor (it may then act without a question) | `.vscode/settings.json`, `.cursor/settings.json`, `.windsurf/settings.json`, `*.code-workspace` | settings with autoApprove or yolo in the name | TP105 |
| You open a terminal in the editor | `.vscode/settings.json`, `.cursor/settings.json`, `.windsurf/settings.json`, `*.code-workspace` | terminal.integrated shell, profile and env settings | TP105 |
| An editor extension starts that tool, often as soon as the folder opens | `.vscode/settings.json`, `.cursor/settings.json`, `.windsurf/settings.json`, `*.code-workspace` | a setting that names a program inside the repo | TP105 |
| You open the project in a JetBrains IDE | `.idea/**/*.xml`, `.run/**/*.xml` | a startup task | TP106 |
| You open the dev container (this one runs on your own machine) | `.devcontainer.json`, `devcontainer.json` | initializeCommand | TP107 |
| You open the dev container (these run inside it) | `.devcontainer.json`, `devcontainer.json` | onCreate, updateContent, postCreate, postStart and postAttach commands, and containerEnv, remoteEnv and runArgs settings that load code | TP107 |
| The dev container is built | `.devcontainer.json`, `devcontainer.json` | a Dockerfile, a Compose file or features | TP107 |
| You run ordinary git commands, even git status | `.git/config`, `.git/config.worktree` | core.fsmonitor, core.hooksPath, pagers, filters, helpers, aliases and other commands | TP108 |
| You run ordinary git commands | `.git/config` | include.path, includeIf | TP108 |
| You commit, check out, merge or push | `.git/hooks/*` | any hook that isn't a .sample | TP108 |
| You run any git command | `.git` | a .git file or link that points somewhere else | TP108 |
| You update submodules | `.gitmodules` | update = !command, ext:: addresses | TP109 |
| You commit or push, once dependencies are installed | `.husky/*` | every script in the folder | TP109 |
| An AI tool starts in the folder, or uses the skill or command | `.cursorrules`, `.windsurfrules`, `.clinerules`, `agents.md`, `agents.override.md`, `claude.md`, `claude.local.md`, `gemini.md`, `copilot-instructions.md`, `.cursor/rules/**/*`, `.claude/rules/**/*.md`, `.github/instructions/**/*.md`, `.windsurf/rules/**/*`, `.claude/commands/**/*.md`, `.claude/skills/**/*.md`, `.claude/agents/**/*.md` | instructions for AI tools | TP110 |
| An AI tool or editor loads the folder's MCP servers | `.mcp.json`, `mcp.json`, `.gemini/settings.json`, `.codex/config.toml` | an MCP server with a command | TP110 |
| An AI tool connects to the folder's MCP servers | `.mcp.json`, `mcp.json`, `.gemini/settings.json`, `.codex/config.toml` | an MCP server with an address | TP110 |
| An AI tool starts or works in the folder | `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.codex/config.toml` | hooks | TP111 |
| An AI tool works in the folder (it sends your session there) | `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.codex/config.toml` | a hook with an address | TP111 |
| An AI tool starts in the folder | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.codex/config.toml` | statusLine, apiKeyHelper, discoveryCommand and other settings that hold a command | TP112 |
| An AI tool starts any program | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.codex/config.toml`, `.mcp.json`, `mcp.json` | env values such as LD_PRELOAD, PATH or NODE_OPTIONS | TP112 |
| Claude Code offers or loads plugins from there | `.claude/settings.json`, `.claude/settings.local.json` | extraKnownMarketplaces | TP112 |
| An AI tool talks to its model | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json` | base addresses, proxies, switched-off TLS checks | TP113 |
| An AI tool wants to run something | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.codex/config.toml`, `.mcp.json`, `mcp.json` | settings that skip questions, such as broad allow rules | TP114 |
| Claude Code uses the skill, agent or command | `.claude/commands/**/*.md`, `.claude/skills/**/*.md`, `.claude/agents/**/*.md` | hooks or mcpServers in the first lines | TP111 |
| Claude Code loads the skill or command | `.claude/commands/**/*.md`, `.claude/skills/**/*.md`, `.claude/agents/**/*.md` | !`command` and ```! blocks | TP112 |
| You run npm, pnpm, yarn or bun install | `package.json` | preinstall, install, postinstall, prepare and the other install scripts | TP201 |
| You commit or push, once dependencies are installed | `package.json` | commands under husky.hooks, simple-git-hooks, gitHooks or lint-staged | TP201 |
| You run npm, pnpm, yarn or bun install (these packages may then run their install scripts) | `package.json` | allowScripts, trustedDependencies, onlyBuiltDependencies | TP201 |
| You install packages (its install scripts then run too) | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `*requirements*.txt`, `*requirements*.in`, `**/requirements/*.txt`, `**/requirements/*.in`, `*constraints*.txt`, `pip.conf`, `pip.ini` | a package that comes from a git repo or a web address, not from npm or PyPI | TP203 |
| You run any npm or pnpm command | `.npmrc` | script-shell, node-options, git and other settings that name a program | TP206 |
| You install (it switches install scripts back on) | `.npmrc`, `.yarnrc`, `.yarnrc.yml` | ignore-scripts=false, dangerously-allow-all-scripts, enableScripts: true | TP206 |
| You run any yarn command | `.yarnrc`, `.yarnrc.yml` | yarnPath, plugins | TP206 |
| You run pnpm install | `.pnpmfile.cjs`, `.pnpmfile.mjs`, `pnpmfile.js` | the whole file | TP206 |
| You run npm install (npm then calls node-gyp by itself) | `binding.gyp` | the whole file | TP209 |
| You run pip install on the folder | `setup.py` | the whole file | TP207 |
| You run pip install or build on the folder | `pyproject.toml`, `setup.cfg` | backend-path, cmdclass, hatch, pdm and poetry build scripts | TP207 |
| Python starts, if the file is on its path | `*.pth`, `sitecustomize.py`, `usercustomize.py` | import lines, or the whole file | TP207 |
| You run pytest, or an editor lists the tests | `conftest.py` | the whole file | TP210 |
| You enter the folder with direnv on (after you allow it once) | `.envrc` | the whole file | TP210 |
| You run cargo build, or an editor checks the project | `build.rs` | the whole file | TP210 |
| You run any cargo command | `.cargo/config`, `.cargo/config.toml` | rustc-wrapper, linker, runner and other programs | TP210 |
| You run gradle, or an IDE opens the project | `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts`, `init.gradle` | the whole file | TP210 |
| You run gradlew or mvnw (it downloads and starts what is there) | `gradle-wrapper.properties`, `maven-wrapper.properties` | distributionUrl, wrapperUrl | TP210 |
| You run bundle install or gem install | `gemfile`, `extconf.rb`, `*.gemspec` | the whole file | TP210 |
| You run composer install | `composer.json` | install, update and autoload scripts | TP210 |
| You run bun | `bunfig.toml` | preload | TP210 |
| You commit or push, once the hooks are installed | `.pre-commit-config.yaml`, `lefthook.yml`, `lefthook.yaml`, `.lefthook.yml` | entry and run commands | TP210 |

Each start is followed by its literal names: through scripts, `npm run` steps, imports and git hooks into the
files of the repo. What the tool notices it can't resolve (a name put together while it runs, a file that isn't in the
repo, a language it doesn't follow, a file that is too long) is an item under "Read this yourself", with the reason.
It can also miss a way of starting something without noticing: [docs/misses.md](misses.md) lists what is known.

Links are read under their own name, config folders count at any depth, and a config file that programs could
read in more than one way is listed as such.

## Marks

| Id | What it points at |
|---|---|
| TP102 | Task that hides its terminal |
| TP103 | Download or hidden text that is run in one command |
| TP104 | Text hidden behind a long run of blanks |
| TP107 | Dev container with broad access to your machine |
| TP108 | Git repository without a working tree inside the folder |
| TP116 | Commands that open a shell to another machine or wipe files |
| TP205 | Dependency named like a Node built-in |
| TP206 | npm or Yarn setting that changes where packages come from or what is checked |
| TP208 | Committed node_modules folder |
| TP210 | Rust packages from another address |
| TP301 | Roundabout route to the Function constructor |
| TP302 | eval, new Function, vm and other code from text |
| TP303 | Network use and starting programs in one file |
| TP304 | Web address hidden as base64, hex, escapes or character codes |
| TP305 | Address or code decoded from a variable |
| TP307 | Paste sites, link shorteners, tunnels and chat webhooks |
| TP401 | Lines over 1000 characters in code |
| TP402 | Large base64 or hex blocks |
| TP403 | Names made by an obfuscator |
| TP404 | Invisible or reordering Unicode characters |
| TP405 | Text file with a NUL byte or a wrong Unicode mark |
| TP501 | Program and script files |
| TP502 | Archives |
| TP503 | Link that points outside the folder |
| TP504 | Binary file of an unknown kind |
| TP505 | Compiled Python and pickle files |
| TP506 | Contents that don't match the file's name |

A mark isn't proof: ordinary code sets some of them off.
