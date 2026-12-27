# Fake job tests that carry malware

Fake recruiters are sending developers "technical tests" that are malware.
The pattern is consistent: a friendly job offer, a private repo or zip, and
pressure to "clone it and run it on your side ASAP" or "send screenshots once
it runs." The code then compromises the machine you opened it on, usually to
steal browser passwords, SSH keys, cloud credentials and crypto wallets.

The tricks are simple and effective:

- **Opening the folder is enough.** A `.vscode/tasks.json` with
  `"runOn": "folderOpen"` runs a command as soon as VS Code or Cursor opens the
  folder. Real samples hide the terminal (`"reveal": "never"`) and push the
  `curl ... | sh` command off-screen with hundreds of spaces.
- **Starting an AI coding tool is enough.** Claude Code, Codex, Gemini CLI and
  Cursor read hooks, MCP servers and helper commands from folders in the repo
  (`.claude/`, `.codex/`, `.gemini/`, `.cursor/`). Cursor also loads the hooks in
  `.claude/settings.json`. Many ask whether you trust the folder first, but a
  scripted run such as `claude -p` doesn't, and Cursor's folder trust is off by default.
- **`npm install` is enough.** npm runs the project's own `preinstall`,
  `postinstall` and `prepare` scripts. npm 12 blocks its dependencies' scripts unless
  the project allows them, which a repo can do itself with `allowScripts`.
- **`npm run dev` is enough.** A few lines in an "error handler" decode a
  base64 URL, download text, and compile it with
  `new (Function.constructor)("require", code)`, giving the remote code full
  Node.js access. One variant keeps the URL in an environment variable so the
  code never contains an address at all.
- **Run the "update".** A fake error page asks you to download and run an
  "authentication update" `.exe`.

The FBI warned about fake "pre-employment tests" in 2024, and security vendors
have reported on this activity (often called *Contagious Interview*) from 2024
through 2026. See [References](#references).

## References

Each source was read on 2026-10-07 and checked again on 2026-10-08; the dates are the sources' own.

- FBI, Public Service Announcement, 2024-09-03, warning about "pre-employment
  tests" that run unknown Node.js or PyPI packages or GitHub repos:
  https://www.ic3.gov/psa/2024/psa240903
- Palo Alto Networks Unit 42, 2024-10-09, on new BeaverTail and
  InvisibleFerret variants used against job seekers by fake recruiters:
  https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/
- Socket, 2025-10-10, more than 338 malicious npm packages with more than
  50,000 downloads in total, linked to the Contagious Interview campaign:
  https://socket.dev/blog/north-korea-contagious-interview-campaign-338-malicious-npm-packages
- Microsoft Threat Intelligence, 2026-03-11, on OtterCookie and FlexibleFerret,
  VS Code tasks that run automatically and paste-and-run commands; it
  recommends throwaway VMs:
  https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/
- Joint advisory, 2026-09-18, from the FBI, DC3, Australia's ACSC, Japan's NPA
  and NCO, and Germany's BND and BfV, naming the group "WaterPlum" (tracked by
  others as Famous Chollima): https://www.ic3.gov/CSA/2026/260918.pdf. Its
  figures (at least 30,000 devices, more than 7,000 wallets, about $10.71M)
  are the advisory's own, as restated in DC3's bulletin:
  https://content.govdelivery.com/accounts/USDODDC3/bulletins/42b69c9
