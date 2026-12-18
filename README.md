# 🐾 leash

**Zero-config guardrails for [Claude Code](https://claude.com/claude-code). Stops the two mistakes that actually hurt — before they run.**

Claude Code can run shell commands and write files. 99% of the time that's exactly what you want. `leash` watches for the 1% that ruins your day:

- 🧨 **Destructive commands** — `rm -rf /`, `rm -rf ~`, force-pushes to `main`, `dd` to a disk, `DROP DATABASE`, `curl … | bash`, `chmod -R 777 /`, and more. Hard-blocked.
- 🔑 **Secret leaks** — an AWS key, GitHub token, Stripe live key or private key about to be written into a source file. You get asked first.
- ⚠️ **Risky-but-recoverable** — `git reset --hard`, `git clean -fdx`, `terraform destroy`, `docker system prune`, a database reset. You get a confirm prompt instead of a surprise.

No config. No account. One install.

Works on **Windows, macOS and Linux** — the hooks are plain Node, not bash, so they don't silently break on Windows the way shell-script hooks often do.

---

## Install

```
/plugin marketplace add leaksshield/leash
/plugin install leash@leaksshield
```

Or in one step (Claude Code v2.1.275+):

```
/plugin install leash --marketplace leaksshield/leash
```

Requires [Node.js](https://nodejs.org) on your PATH (you almost certainly have it). That's it — the guardrails are active on your next turn.

---

## What it does

`leash` adds two `PreToolUse` hooks:

| Hook | Watches | Action |
|------|---------|--------|
| `guard-bash` | every `Bash` command | **block** destructive commands, **ask** on risky ones |
| `guard-secrets` | every `Write` / `Edit` | **ask** before a real-looking secret lands in a file |

### Blocked outright (high-precision)
Recursive deletes of `/`, `~`, the current dir or a system path · `dd`/`mkfs`/`shred` to a device · redirects to `/dev/sd*` · fork bombs · force-push to `main`/`master`/`develop`/`release`/`prod*` · piping a download into a shell · `chmod -R 777` / recursive `chown` on system paths · `DROP DATABASE` · reading private-key/credential files · exfiltrating a secret file over the network.

### Asked first (recoverable, but you probably want to look)
`git reset --hard`, `git clean -f`, any force-push, `git checkout -- .`, history rewrites · `DROP TABLE`/`TRUNCATE`/`DELETE` without `WHERE` · framework DB resets (`rails db:drop`, `artisan migrate:fresh`, `prisma migrate reset`, …) · `npm publish` and friends · `sudo` package installs · deleting a lockfile then installing · `npx`/`pip install` from a URL · destructive `aws`/`gcloud`/`az`/`kubectl`/`terraform`/`docker` · dumping or reading env/`.env`.

### Secret detection
Flags AWS keys, GitHub/GitLab tokens, Google, OpenAI, Anthropic, Stripe **live** keys, Slack, SendGrid, npm, PyPI, Hugging Face tokens and PEM private keys when they're about to be written into a **source** file. It deliberately stays quiet for `.env`/`*.pem` files (that's where secrets belong) and for `*.example`/`*.sample`/`*.template` and placeholder values, to keep false positives low.

---

## Honest limitations

`leash` is **defense-in-depth, not a security boundary.** It catches common, accidental cases; it is not a sandbox and a determined process can bypass it (obfuscation, encoding, unusual quoting). Specifically:

- It only sees what **Claude Code** runs. Commands you type yourself in a terminal, and commits you make by hand, are not covered.
- For commit-time secret scanning that also catches manual commits, add a git `pre-commit` hook such as [gitleaks](https://github.com/gitleaks/gitleaks). `leash` complements that; it doesn't replace it.
- Matching is heuristic. If something slips through or a rule is too eager, please [open an issue](https://github.com/leaksshield/leash/issues) with the command.

Every block and prompt is something you can override in the moment — `leash` never makes a decision you can't undo.

---

## Pro (coming soon)

A paid pack is in the works for teams that want more: your own rules, per-repo and per-branch severity, an audit log, a quote-aware command parser that unwraps `bash -c`/encoded commands, the full cloud-destructive rule set, and noisier opt-in detectors (JWTs, high-entropy strings, `.env` assignments). The free plugin here stays free and MIT-licensed.

---

## Not affiliated with Anthropic

`leash` is an independent, third-party plugin. "Claude" and "Claude Code" are trademarks of Anthropic; this project is not endorsed by or affiliated with Anthropic.

## Credits & license

MIT © 2026 Leak Shield Technologies LLC. The detection regexes are original, written from public vendor token formats and documented command behaviour; [gitleaks](https://github.com/gitleaks/gitleaks) (MIT) and [detect-secrets](https://github.com/Yelp/detect-secrets) (Apache-2.0) were used as references for which secret formats exist.
