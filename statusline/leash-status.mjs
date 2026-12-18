#!/usr/bin/env node
// Optional bonus: a Claude Code status line showing model, context use and session cost.
// A plugin cannot install a status line for you, so this is opt-in. Add to your
// settings.json (user or project):
//
//   "statusLine": { "type": "command", "command": "node ~/.claude/leash-status.mjs" }
//
// On Windows use a forward-slash path, e.g. "node C:/Users/you/.claude/leash-status.mjs".
import { readFileSync } from "node:fs";

let d = {};
try {
  d = JSON.parse(readFileSync(0, "utf8"));
} catch {
  process.exit(0);
}

const model = d.model?.display_name ?? "?";
const ctx = Math.floor(d.context_window?.used_percentage ?? 0);
const cost = d.cost?.total_cost_usd ?? 0;
process.stdout.write(`🐾 ${model}  ${ctx}% ctx  $${cost.toFixed(2)}`);
