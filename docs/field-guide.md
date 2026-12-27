# Field guide: take-home triage checklist

Adapted from the author's own triage notes on fake-interview repos.

**Before you touch any code**

- [ ] Does the repo match the job? A "Web3 fintech" role with a generic
      personal-finance app, or a WordPress role with a Next.js casino, is a red
      flag.
- [ ] Are you being rushed to run it ("run it and tell me if it works",
      "just send screenshots")? Real interviewers let you read first.
- [ ] Is the account or organisation brand new, with one repo and one or two
      "initial commit"s?
- [ ] Do commits claim to be from a well-known developer but show as
      unverified? A displayed author name proves nothing.
- [ ] Will the contact answer technical questions about the code before you
      run it?

One red flag means slow down. Two or more means decline.

**Read without running**

- [ ] View files in the browser or unzip from a terminal. Do not "Open in
      editor", do not `npm install`.
- [ ] Run `takehome-preflight` on the unpacked folder and read every file and
      command it lists. It doesn't judge the rest, so carry on below.
- [ ] Read `.vscode/`, `.idea/`, `.devcontainer/` and any `*.code-workspace`
      by hand, and **scroll right** on every line.
- [ ] Read `package.json` scripts and the lockfile's `resolved` URLs.
- [ ] Read server start-up files, middleware, route handlers and anything
      named `errorHandler`, `logger` or `utils`. Look for `Function.constructor`,
      `new Function`, `eval`, `atob(process.env...)`, and encoded strings.

**Harden your editor**

- [ ] Keep VS Code Workspace Trust **on** and open unknown folders in
      Restricted Mode. Restricted Mode blocks automatic tasks.
- [ ] Don't click "Allow" when VS Code asks about automatic tasks. It is saved in
      your user settings and covers every folder, not just this one.
- [ ] In Cursor, turn Workspace Trust on (`security.workspace.trust.enabled`). It is
      off by default.
- [ ] Do not let AI coding agents auto-approve commands in an unknown repo.

**If you must run it**

- [ ] Only in a throwaway VM with no secrets, ideally with networking off.
- [ ] Never run an `.exe`, installer or "update" that shows up during an
      application or interview.

**If you already ran it on your machine**

- [ ] Disconnect it from the network, then from a *different, clean* device
      move crypto funds to new wallets and rotate passwords, SSH keys, API
      tokens and cloud credentials. Revoke active sessions (GitHub, email,
      cloud consoles).
- [ ] Reinstall the machine if you can.

**Report it.** Report the repo to the code host's abuse team, the job post to
the hiring platform, payload hosts to their provider, and (in the US) the
incident to the FBI's IC3. Reports get repos taken down before the next
person opens them.
