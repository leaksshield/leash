# 🐾 leash

Zero-config safety guardrails for Claude Code. `leash` adds two `PreToolUse` hooks that watch what the agent does:

- **Blocks destructive shell commands** — `rm -rf /`, force-pushes to `main`, `dd` to a disk, `DROP DATABASE`, `curl … | bash`, `chmod -R 777 /` and more.
- **Flags risky-but-recoverable commands** — `git reset --hard`, `git clean -fdx`, `terraform destroy`, database resets — with a confirm prompt instead of a surprise.
- **Catches secret leaks** — an AWS key, GitHub/Stripe/OpenAI token or private key about to be written into a source file.

Hooks are plain Node (no bash), so they work on **Windows, macOS and Linux**. No config, no account.

Install:

```
/plugin marketplace add leaksshield/leash
/plugin install leash@leaksshield
```

Requires Node.js on your PATH. `leash` is defense-in-depth, not a security boundary, and every prompt is overridable. Full docs, limitations and credits are in the [repository README](https://github.com/leaksshield/leash). Not affiliated with Anthropic.
