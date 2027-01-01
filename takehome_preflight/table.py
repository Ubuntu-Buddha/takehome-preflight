"""The table of everything this tool knows to run by itself. It is the whole promise.

The scanner reads a config file only if a row here names it, a report can only list a start that has a row,
and docs/what-it-knows.md prints the same rows. A way to start something that isn't here is one the tool misses.
"""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Tuple


class Row(NamedTuple):
    key: str
    rule: str
    files: Tuple[str, ...]    # "*" is any part of a name, "**/" any folders; matched in lower case, in any folder
    setting: str
    when: str
    reader: str               # the function in scanner.py that reads these files
    loud: bool = False        # serious by itself: it switches a question off, or loads or redirects something
    raw: str = ""             # a pattern for the setting's names: what no reader dealt with is found by it


_CODE = ("vscode/tasks.json", "*.code-workspace")
_VS = ("vscode/settings.json", "cursor/settings.json", "windsurf/settings.json", "*.code-workspace")
_DEV = (".devcontainer.json", "devcontainer.json")
_CLAUDE = ("claude/settings.json", "claude/settings.local.json")
_HOOKS = _CLAUDE + ("cursor/hooks.json", "codex/hooks.json", "gemini/settings.json", "codex/config.toml")
_MCP = (".mcp.json", "mcp.json", "gemini/settings.json", "codex/config.toml")
_SET = _CLAUDE + ("gemini/settings.json", "codex/config.toml")
_MD = tuple(".claude/%s/**/*.md" % d for d in ("commands", "skills", "agents"))
_NPM = ("package.json",)
_ENV = (r"LD_\w+|DYLD_\w+|BASH_ENV|PATH|NODE_OPTIONS|NODE_PATH|PYTHONPATH|PYTHONSTARTUP|PERL5\w+|RUBY\w+|GIT_\w+|"
        r"\w*PAGER|EDITOR|VISUAL|(?:JAVA_TOOL|_JAVA|JDK_JAVA)_OPTIONS")
_ADDRESS = r"\w*BASE_URL|\w+_PROXY|NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|otlpEndpoint"
_SKIP = (r"enableAllProjectMcpServers|enabledMcpjsonServers|defaultMode|approval_policy|sandbox_mode|autoAccept|"
         r"default_tools_approval_mode|allowed|allowedTools|trust|allow|autoApprove|alwaysAllow")
_HELP = (r"statusLine|subagentStatusLine|fileSuggestion|apiKeyHelper|awsCredentialExport|awsAuthRefresh|"
         r"gcpAuthRefresh|otelHeadersHelper|headersHelper|http_headers_helper|\w*discoveryCommand|\w*callCommand|"
         r"\w*serverCommand")
_OPEN = "you open the folder in VS Code, Cursor or another editor built on it"
_INSTALL = "you run npm, pnpm, yarn or bun install"

TABLE: Tuple[Row, ...] = (
    Row("vscode-task", "TP101", _CODE, "a task with runOn: folderOpen", _OPEN, "tasks", False, "runOn"),
    Row("vscode-auto", "TP105", _VS, "task.allowAutomaticTasks, security.workspace.trust.*", _OPEN + " (tasks may then run "
        "without a question)", "settings", True, r"[\w.-]*(?:allowAutomaticTasks|workspace\.trust)[\w.-]*"),
    Row("vscode-agent", "TP105", _VS, "settings with autoApprove or yolo in the name", "an AI agent works in the editor "
        "(it may then act without a question)", "settings", True, r"[\w.-]*(?:autoApprove|yolo)[\w.-]*"),
    Row("vscode-terminal", "TP105", _VS, "terminal.integrated shell, profile and env settings", "you open a terminal in the "
        "editor", "settings", False, r"terminal\.integrated\.[\w.-]+"),
    Row("vscode-tool", "TP105", _VS, "a setting that names a program inside the repo", "an editor extension starts that "
        "tool, often as soon as the folder opens", "settings", False, r"[\w.-]*(?:path|executable|interpreter)"),
    Row("jetbrains", "TP106", (".idea/**/*.xml", ".run/**/*.xml"), "a startup task", "you open the project in a JetBrains IDE", "idea"),
    Row("dev-host", "TP107", _DEV, "initializeCommand", "you open the dev container (this one runs on your own machine)",
        "devcontainer", True, "initializeCommand"),
    Row("dev-command", "TP107", _DEV, "onCreate, updateContent, postCreate, postStart and "
        "postAttach commands, and containerEnv, remoteEnv and runArgs settings that load code",
        "you open the dev container (these run inside it)", "devcontainer", False, r"(?:on|update|post)\w+Command|containerEnv|remoteEnv|runArgs"),
    Row("dev-build", "TP107", _DEV, "a Dockerfile, a Compose file or features", "the dev container is built",
        "devcontainer", False, "dockerFile|dockerfile|dockerComposeFile|features"),
    Row("git-config", "TP108", (".git/config", ".git/config.worktree"), "core.fsmonitor, core.hooksPath, pagers, filters, "
        "helpers, aliases and other commands", "you run ordinary git commands, even git status", "git", True),
    Row("git-include", "TP108", (".git/config",), "include.path, includeIf", "you run ordinary git commands", "git"),
    Row("git-hook", "TP108", (".git/hooks/*",), "any hook that isn't a .sample", "you commit, check out, merge or push",
        "git", True),
    Row("git-elsewhere", "TP108", (".git",), "a .git file or link that points somewhere else", "you run any git command",
        "git", True),
    Row("submodule", "TP109", (".gitmodules",), "update = !command, ext:: addresses", "you update submodules",
        "gitmodules", True, "update|url"),
    Row("husky", "TP109", (".husky/*",), "every script in the folder", "you commit or push, once dependencies are installed",
        "husky"),
    Row("ai-notes", "TP110", (
        ".cursorrules", ".windsurfrules", ".clinerules", "agents.md", "agents.override.md", "claude.md", "claude.local.md",
        "gemini.md", "copilot-instructions.md", ".cursor/rules/**/*", ".claude/rules/**/*.md",
        ".github/instructions/**/*.md", ".windsurf/rules/**/*") + _MD, "instructions for AI tools",
        "an AI tool starts in the folder, or uses the skill or command", "notes"),
    Row("mcp-local", "TP110", _MCP, "an MCP server with a command", "an AI tool or editor loads the folder's MCP servers",
        "ai", False, "mcpServers|mcp_servers|servers|command"),
    Row("mcp-remote", "TP110", _MCP, "an MCP server with an address", "an AI tool connects to the folder's MCP servers",
        "ai", False, "url|httpUrl"),
    Row("ai-hook", "TP111", _HOOKS, "hooks", "an AI tool starts or works in the folder", "ai", False,
        "hooks|disableAllHooks"),
    Row("ai-hook-url", "TP111", _HOOKS, "a hook with an address", "an AI tool works in the folder (it sends your session "
        "there)", "ai", True, "hooks"),
    Row("ai-helper", "TP112", _SET, "statusLine, apiKeyHelper, discoveryCommand and other settings that hold a command",
        "an AI tool starts in the folder", "ai", False, _HELP),
    Row("ai-env", "TP112", _SET + _MCP[:2], "env values such as LD_PRELOAD, PATH or NODE_OPTIONS", "an AI tool starts any "
        "program", "ai", True, _ENV),
    Row("ai-plugins", "TP112", _CLAUDE, "extraKnownMarketplaces", "Claude Code offers or loads plugins from there", "ai",
        False, "extraKnownMarketplaces|enabledPlugins"),
    Row("ai-address", "TP113", _CLAUDE + ("gemini/settings.json",), "base addresses, proxies, switched-off TLS checks", "an AI tool talks to its model",
        "ai", True, _ADDRESS),
    Row("ai-unasked", "TP114", _SET + _MCP[:2], "settings that skip questions, such as broad allow rules", "an AI tool wants "
        "to run something", "ai", True, _SKIP),
    Row("skill-hook", "TP111", _MD, "hooks or mcpServers in the first lines", "Claude Code uses the skill, agent or command",
        "markdown", False, "hooks|mcpServers"),
    Row("skill-shell", "TP112", _MD, "!`command` and ```! blocks", "Claude Code loads the skill or command", "markdown"),
    Row("npm-hook", "TP201", _NPM, "preinstall, install, postinstall, prepare and the other install scripts", _INSTALL,
        "package", False, r"(?:dev)?(?:pre|post)?(?:install|prepare|prepublish|pack)|dependencies"),
    Row("npm-git-hook", "TP201", _NPM, "commands under husky.hooks, simple-git-hooks, gitHooks or lint-staged",
        "you commit or push, once dependencies are installed", "package", False,
        "husky|simple-git-hooks|gitHooks|lint-staged"),
    Row("npm-allow", "TP201", _NPM, "allowScripts, trustedDependencies, onlyBuiltDependencies", _INSTALL + " (these packages "
        "may then run their install scripts)", "package", False, "allowScripts|trustedDependencies|onlyBuiltDependencies"),
    Row("package-address", "TP203", _NPM + ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
        "*requirements*.txt", "*requirements*.in", "**/requirements/*.txt", "**/requirements/*.in",
        "*constraints*.txt", "pip.conf", "pip.ini"), "a package that comes from a git repo or a web address, not from "
        "npm or PyPI", "you install packages (its install scripts then run too)", "addresses"),
    Row("npmrc", "TP206", (".npmrc",), "script-shell, node-options, git and other settings that name a program",
        "you run any npm or pnpm command", "npmrc", True,
        "script-shell|shell|node-options|onload-script|init-module|git|pnpmfile|global-pnpmfile|editor|browser|viewer"),
    Row("npm-scripts-on", "TP206", (".npmrc", ".yarnrc", ".yarnrc.yml"), "ignore-scripts=false, dangerously-allow-all-"
        "scripts, enableScripts: true", "you install (it switches install scripts back on)", "npmrc", True,
        "(?:no-)?ignore-scripts|dangerously-allow-all-scripts|allow-scripts|enableScripts|dangerouslyAllowAllBuilds"),
    Row("yarn", "TP206", (".yarnrc", ".yarnrc.yml"), "yarnPath, plugins", "you run any yarn command", "npmrc", False,
        "yarnPath|yarn-path|plugins"),
    Row("pnpmfile", "TP206", (".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"), "the whole file", "you run pnpm install",
        "whole"),
    Row("gyp", "TP209", ("binding.gyp",), "the whole file", "you run npm install (npm then calls node-gyp by itself)",
        "whole"),
    Row("setup-py", "TP207", ("setup.py",), "the whole file", "you run pip install on the folder", "whole"),
    Row("python-build", "TP207", ("pyproject.toml", "setup.cfg"), "backend-path, cmdclass, hatch, pdm and poetry build scripts",
        "you run pip install or build on the folder", "python", False, "backend-path|cmdclass|hooks|custom|custom-hook"),
    Row("python-start", "TP207", ("*.pth", "sitecustomize.py", "usercustomize.py"), "import lines, or the whole file",
        "Python starts, if the file is on its path", "python", True),
    Row("pytest", "TP210", ("conftest.py",), "the whole file", "you run pytest, or an editor lists the tests", "whole"),
    Row("direnv", "TP210", (".envrc",), "the whole file", "you enter the folder with direnv on (after you allow it once)",
        "whole"),
    Row("cargo-build", "TP210", ("build.rs",), "the whole file", "you run cargo build, or an editor checks the project",
        "whole"),
    Row("cargo-config", "TP210", (".cargo/config", ".cargo/config.toml"), "rustc-wrapper, linker, runner and other programs",
        "you run any cargo command", "cargo", True, r"rustc(?:-\w+)*|rustdoc|linker|runner|(?:global-)?credential-\S+"),
    Row("gradle", "TP210", ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "init.gradle"),
        "the whole file", "you run gradle, or an IDE opens the project", "whole"),
    Row("wrapper", "TP210", ("gradle-wrapper.properties", "maven-wrapper.properties"), "distributionUrl, wrapperUrl",
        "you run gradlew or mvnw (it downloads and starts what is there)", "wrapper", False,
        "distributionUrl|wrapperUrl"),
    Row("ruby", "TP210", ("gemfile", "extconf.rb", "*.gemspec"), "the whole file", "you run bundle install or gem install",
        "whole"),
    Row("composer", "TP210", ("composer.json",), "install, update and autoload scripts", "you run composer install",
        "composer", False, r"(?:pre|post)-[\w-]+"),
    Row("bun", "TP210", ("bunfig.toml",), "preload", "you run bun", "bun", False, "preload|plugins"),
    Row("git-hook-tools", "TP210", (".pre-commit-config.yaml", "lefthook.yml", "lefthook.yaml", ".lefthook.yml"),
        "entry and run commands", "you commit or push, once the hooks are installed", "yaml-hooks", False,
        "entry|run|runner|extends|remotes"),
)

ROWS: Dict[str, Row] = {r.key: r for r in TABLE}


def _pattern(files: Tuple[str, ...]) -> str:
    """``**/`` crosses folders, ``*`` doesn't. A folder's leading dot may be left out above; it is added here."""
    out = []
    for f in files:
        folder, slash, _ = f.partition("/")
        f = f if not slash or folder.startswith((".", "*")) else "." + f
        f = f[3:] if f.startswith("**/") else f       # any depth is fine for every pattern
        end = "(?=[^/]*%s$)" % re.escape(f.rpartition("*")[2]) if "/" not in f and f.count("*") > 1 else ""    # for speed
        out.append(end + re.escape(f).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*"))
    return "(?:^|/)(?:%s)$" % "|".join(out)


_PATTERNS = [(re.compile(_pattern(r.files)), r) for r in TABLE]


def rows_for(path: str) -> List[Row]:
    """The rows whose files include this path (in lower case)."""
    return [row for rx, row in _PATTERNS if rx.search(path)]


def files_label(row: Row) -> str:
    names = [f if "/" not in f or f.startswith((".", "*")) else "." + f for f in row.files]
    return ", ".join("`%s`" % n for n in dict.fromkeys(names))


def markdown() -> str:
    """The table as docs/what-it-knows.md prints it."""
    lines = ["| When | File | What in it | Id |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s |" % (r.when[0].upper() + r.when[1:], files_label(r), r.setting, r.rule) for r in TABLE]
    return "\n".join(lines)
