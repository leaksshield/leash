#!/usr/bin/env node
// leash — PreToolUse guard for Bash. Blocks destructive commands, asks on risky ones.
// Copyright (c) 2026 Leak Shield Technologies LLC. MIT License.
import { readFileSync } from "node:fs";
import { scanCommand } from "./lib/rules.mjs";

function emit(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision, // "deny" | "ask"
        permissionDecisionReason: reason,
      },
    })
  );
  process.exit(0);
}

let raw = "";
try {
  raw = readFileSync(0, "utf8");
} catch {
  // Could not read hook input at all: fail closed (rare; Claude Code always pipes JSON).
  process.stderr.write("leash: could not read hook input");
  process.exit(2);
}

let input;
try {
  input = JSON.parse(raw);
} catch {
  process.stderr.write("leash: could not parse hook input");
  process.exit(2);
}

if (input?.tool_name && input.tool_name !== "Bash") process.exit(0);

const command = input?.tool_input?.command ?? "";
let result = null;
try {
  result = scanCommand(command);
} catch {
  // A bug in matching must never block normal work: fail open on internal error.
  process.exit(0);
}

if (result) emit(result.decision, result.reason);
process.exit(0);
