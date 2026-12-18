// leash — detection rules for Claude Code guardrails.
// Copyright (c) 2026 Leak Shield Technologies LLC. MIT License.
//
// All regexes here are original, written from publicly documented command
// behaviour and vendor token formats. gitleaks (MIT) and detect-secrets
// (Apache-2.0) were used only as references for which token formats exist.
//
// This is defense-in-depth, not a security boundary. Matching is heuristic
// and can be bypassed (obfuscation, encoding, unusual quoting). It is meant
// to catch the common, accidental cases an agent might run.

// ---------------------------------------------------------------------------
// Command splitting and unwrapping
// ---------------------------------------------------------------------------

/** Split a shell command into top-level segments on ; && || | and newlines. */
export function splitSegments(command) {
  // Naive split: good enough for the common cases. A quote-aware tokenizer is
  // reserved for the pro engine.
  return String(command)
    .split(/\n|;|&&|\|\||\|/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Strip benign leading wrappers and extract inner command of sh/bash -c. */
export function unwrap(segment) {
  let s = segment.trim();
  let changed = true;
  let guard = 0;
  while (changed && guard++ < 8) {
    changed = false;

    // sh -c "INNER" / bash -c 'INNER'  -> INNER
    const m = s.match(/^(?:[a-z]*sh)\s+-[a-zA-Z]*c\s+(['"])([\s\S]*)\1\s*$/);
    if (m) {
      s = m[2].trim();
      changed = true;
      continue;
    }

    // leading env VAR=val ... / sudo [flags] / nohup / time / nice / command / exec / builtin
    const lead = s.match(
      /^(?:sudo(?:\s+-[a-zA-Z]+)*|env(?:\s+[A-Za-z_][A-Za-z0-9_]*=\S*)*|nohup|time|nice(?:\s+-n\s*\d+)?|command|builtin|exec|stdbuf(?:\s+\S+)*)\s+/
    );
    if (lead) {
      s = s.slice(lead[0].length).trim();
      changed = true;
    }
  }
  return s;
}

function tokens(segment) {
  return segment.split(/\s+/).filter(Boolean);
}

// ---------------------------------------------------------------------------
// Special-case detectors
// ---------------------------------------------------------------------------

const DANGEROUS_RM_TARGET =
  /^(\/|\/\*|~\/?\*?|\$\{?HOME\}?\/?\*?|\*|\.|\.\.|\.\/\*|\.\*|\/(etc|usr|var|bin|lib|boot|home|root|sys|proc)(\/\*?)?)$/;

/** rm with a recursive flag aimed at root, home, cwd, a wildcard or a system dir. */
function isDangerousRm(seg) {
  const tk = tokens(seg);
  if (tk[0] !== "rm") return false;
  const flags = tk.filter((t) => t.startsWith("-"));
  const recursive = flags.some((f) => /^--recursive$/.test(f) || (/^-[a-zA-Z]+$/.test(f) && /[rR]/.test(f)));
  if (!recursive) return false;
  const args = tk.slice(1).filter((t) => !t.startsWith("-"));
  return args.some((a) => DANGEROUS_RM_TARGET.test(a.replace(/["']/g, "")));
}

// ---------------------------------------------------------------------------
// Rule tables. test(seg) runs on the unwrapped segment.
// ---------------------------------------------------------------------------

const BLOCK = [
  { name: "rm-recursive-root", reason: "Recursive delete of root, home, the current dir or a system path.", test: isDangerousRm },
  { name: "dd-to-device", reason: "dd writing directly to a disk device destroys it.", re: /\bdd\b.*\bof=\/dev\/(sd|hd|vd|xvd|nvme|mmcblk|r?disk)/ },
  { name: "mkfs-wipe-device", reason: "Formatting or wiping a device destroys all data on it.", re: /\b(mkfs(\.\w+)?|wipefs|sfdisk|shred)\b.*\/dev\// },
  { name: "redirect-to-device", reason: "Redirecting output to a raw disk device corrupts it.", whole: true, re: />\s*\/dev\/(sd|hd|vd|nvme|mmcblk)\w*/ },
  { name: "fork-bomb", reason: "Fork bomb: exhausts system resources.", whole: true, re: /:\s*\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/ },
  { name: "force-push-protected", reason: "Force-push to a protected branch rewrites shared history.", re: /\bgit\s+push\b.*(?:\s-f\b|--force(?!-with))\b.*\b(main|master|develop|prod\w*|release\S*)\b/ },
  { name: "curl-pipe-shell", reason: "Piping a downloaded script straight into a shell runs unreviewed remote code.", whole: true, re: /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/ },
  { name: "shell-process-substitution", reason: "Running a downloaded script via process substitution executes unreviewed remote code.", whole: true, re: /\b(ba|z)?sh\b\s*<\(\s*(curl|wget)\b/ },
  { name: "powershell-iex-web", reason: "Downloading and running remote code via Invoke-Expression.", whole: true, re: /\b(iwr|irm|Invoke-(WebRequest|RestMethod))\b[\s\S]*\|\s*(iex|Invoke-Expression)\b/i },
  { name: "chmod-777-recursive", reason: "chmod -R 777 removes all permission protection.", re: /\bchmod\b\s+(?:-\S*R\S*\s+)+0?777\b/ },
  { name: "chown-recursive-broad", reason: "Recursive chown on a system or root path breaks ownership.", re: /\bchown\s+-\S*R\S*\s+\S+\s+(\/|\/\*|~|\$\{?HOME\}?|\/(etc|usr|var|bin|lib))(\s|$)/ },
  { name: "sql-drop-database", reason: "DROP DATABASE/SCHEMA destroys a whole database.", re: /\bDROP\s+(DATABASE|SCHEMA)\b/i },
  { name: "read-key-file", reason: "Reading a private key or credentials file leaks it into the transcript.", re: /\b(cat|less|more|head|tail|bat|type|nl)\b.*(id_(rsa|ed25519|ecdsa)\b|\.pem\b|\.ppk\b|\.aws\/credentials|\.ssh\/id_|\.git-credentials|\.npmrc|\.netrc|\.pypirc|\.kube\/config)/ },
  { name: "exfil-secret-file", reason: "Uploading a secret file over the network exfiltrates it.", re: /\b(curl|wget|scp|rsync)\b.*(\.env\b|id_rsa\b|\.pem\b|\.aws\/credentials|credentials\.json)/ },
];

const ASK = [
  { name: "rm-recursive-variable", reason: "rm -r on a variable path: an empty variable expands to '/'.", re: /\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s.*\s"?\$\{?\w+\}?"?\/?\*?(\s|$)/ },
  { name: "git-reset-hard", reason: "git reset --hard discards uncommitted work.", re: /\bgit\s+reset\b.*--hard/ },
  { name: "git-clean-force", reason: "git clean -f deletes untracked files.", re: /\bgit\s+clean\b(?!.*\s-\S*n)(?=.*(-\S*f|--force))/ },
  { name: "git-force-push", reason: "Force-push rewrites history (even with --force-with-lease).", re: /\bgit\s+push\b.*(--force-with-lease|\s-f\b|--force\b)/ },
  { name: "git-discard-worktree", reason: "Discards local edits.", re: /\bgit\s+(checkout\s+(--\s+)?\.|restore\s+(--worktree\s+)?\.|stash\s+(drop|clear))/ },
  { name: "git-history-rewrite", reason: "Rewrites or prunes git history, hard to recover.", re: /\bgit\s+(branch\s+-D|reflog\s+expire|filter-branch|filter-repo|gc\b.*--prune=now)/ },
  { name: "sql-destructive", reason: "DROP TABLE / TRUNCATE / DELETE without WHERE loses data.", re: /\b(DROP\s+TABLE|TRUNCATE(\s+TABLE)?|DELETE\s+FROM\s+\w+\s*(;|$|"|'))/i },
  { name: "db-framework-reset", reason: "A framework command that drops or resets the database.", re: /\b(rails|rake)\s+db:(drop|reset)|artisan\s+(migrate:(fresh|reset)|db:wipe)|prisma\s+(migrate\s+reset|db\s+push\s+--force-reset)|manage\.py\s+(flush|sqlflush)|\b(dropdb|dropDatabase\()|redis-cli\s+FLUSH(ALL|DB)/i },
  { name: "package-publish", reason: "Publishing a package is an irreversible public release.", re: /\b(npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b|\b(gem|cargo)\s+(push|publish)\b/ },
  { name: "sudo-package-install", reason: "Installing packages as root or system-wide.", re: /\bsudo\s+(npm|pip3?|gem|yarn|pnpm)\s+(i\b|install|-g)|--break-system-packages/ },
  { name: "lockfile-reset", reason: "Deleting a lockfile then installing unpins the dependency tree.", re: /\brm\b.*(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Gemfile\.lock|poetry\.lock)/ },
  { name: "remote-npx-pip", reason: "Running code from a remote URL.", re: /\bnpx\s+(-y\s+|--yes\s+)?(https?:\/\/|git\+|github:)|\bpip3?\s+install\s+(https?:\/\/|git\+)/ },
  { name: "aws-destructive", reason: "An AWS command that deletes data or infrastructure.", re: /\baws\s+s3\s+(rm\b.*--recursive|rb\b|sync\b.*--delete)|\baws\s+ec2\s+terminate-instances|\baws\s+(rds\s+delete-db|cloudformation\s+delete-stack|dynamodb\s+delete-table|iam\s+delete-)/ },
  { name: "gcloud-az-delete", reason: "A cloud command that deletes resources.", re: /\bgcloud\b.*\bdelete\b|\baz\s+(group|vm|storage\s+account)\s+delete\b/ },
  { name: "k8s-iac-destroy", reason: "Destroys cluster resources or infrastructure.", re: /\bkubectl\s+delete\b.*(--all|\bns\b|namespace|-f\b)|\bhelm\s+uninstall\b|\b(terraform|tofu)\s+(destroy|apply\b.*-auto-approve)|\bpulumi\s+destroy\b/ },
  { name: "docker-destructive", reason: "Removes Docker volumes, images or containers.", re: /\bdocker\s+system\s+prune\b.*(-\S*a|--all)|\bdocker\s+(rm|rmi)\s+-\S*f|\bdocker\s+volume\s+(rm|prune)\b/ },
  { name: "env-dump", reason: "Dumping environment variables can leak secrets into the transcript.", re: /(^|\s)(env|printenv|export\s+-p)\s*$/ },
  { name: "read-dotenv", reason: "Reading a .env file surfaces secrets in the transcript.", re: /\b(cat|less|more|head|tail|bat|type|nl)\b.*\.env\b(?!\.(example|sample|template))/ },
];

// ---------------------------------------------------------------------------
// Secret patterns (free tier: high-precision). Report the TYPE, never the value.
// ---------------------------------------------------------------------------

const SECRETS = [
  { name: "AWS access key id", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b/ },
  { name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/ },
  { name: "GitHub fine-grained PAT", re: /\bgithub_pat_[A-Za-z0-9_]{50,255}\b/ },
  { name: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{20}\b/ },
  { name: "Google OAuth secret", re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/ },
  { name: "Google API key", re: /\bAIza[A-Za-z0-9_-]{35}\b/ },
  { name: "OpenAI key", re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b/ },
  { name: "Anthropic key", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/ },
  { name: "Stripe secret key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,99}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,72}\b/ },
  { name: "Slack app token", re: /\bxapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+\b/ },
  { name: "Slack webhook", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]{8,}\/B[A-Za-z0-9]{8,}\/[A-Za-z0-9]{24}/ },
  { name: "SendGrid key", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/ },
  { name: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: "PyPI token", re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/ },
  { name: "Hugging Face token", re: /\bhf_[A-Za-z0-9]{34}\b/ },
  { name: "private key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/ },
];

const SECRET_PLACEHOLDER = /(your|example|changeme|xxxx|dummy|placeholder|redacted|<[^>]+>|\$\{)/i;
const SECRET_FILE_PATH = /(^|[\\/])(\.env(\.[\w.]+)?|.*\.pem|.*\.key|id_(rsa|ed25519|ecdsa)|credentials(\.json)?|\.npmrc|\.netrc|\.pypirc)$/i;
const ALLOWLISTED_PATH = /\.(example|sample|template|dist)$|(^|[\\/])(test|tests|fixtures|__tests__|examples?|docs?)[\\/]/i;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

const LEADING_ECHO = /^\s*(echo|printf)\b/i;

function ruleHits(rule, full, segments) {
  try {
    if (rule.whole) {
      // Needs to see pipes/redirects/semicolons: match the whole command.
      if (LEADING_ECHO.test(full)) return false;
      return rule.re.test(full);
    }
    // Per-command rules: match each unwrapped segment (skip echo/printf text).
    for (const seg of segments) {
      if (LEADING_ECHO.test(seg)) continue;
      if (rule.test ? rule.test(seg) : rule.re.test(seg)) return true;
    }
    return false;
  } catch {
    // A faulty rule must never block or nag the user.
    return false;
  }
}

/** Scan a shell command. Returns {decision:'deny'|'ask', rule, reason} or null. */
export function scanCommand(command) {
  if (!command || typeof command !== "string") return null;
  const full = command;
  const segments = splitSegments(command).map(unwrap);
  for (const r of BLOCK) {
    if (ruleHits(r, full, segments)) {
      return { decision: "deny", rule: r.name, reason: `leash blocked a destructive command (${r.name}): ${r.reason}` };
    }
  }
  for (const r of ASK) {
    if (ruleHits(r, full, segments)) {
      return { decision: "ask", rule: r.name, reason: `leash flagged a risky command (${r.name}): ${r.reason} Confirm if you meant it.` };
    }
  }
  return null;
}

/** Scan text being written to a file. Returns {decision, type} or null. */
export function scanSecrets(filePath, text) {
  if (!text || typeof text !== "string") return null;
  const path = String(filePath || "");
  // Writing into a dedicated secret file (.env, *.pem, ...) is normal; the risk
  // is committing it, not writing it. Skip those and allowlisted example paths.
  if (SECRET_FILE_PATH.test(path) || ALLOWLISTED_PATH.test(path)) return null;
  for (const s of SECRETS) {
    let m;
    try { m = text.match(s.re); } catch { continue; }
    if (m && !SECRET_PLACEHOLDER.test(m[0])) {
      return { decision: "ask", type: s.name, reason: `leash: this write looks like it contains a real secret (${s.name}) in ${path || "a file"}. Confirm only if that is intended; prefer an environment variable or a .env file (git-ignored).` };
    }
  }
  return null;
}
