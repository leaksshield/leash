#!/usr/bin/env node
// leash — PreToolUse guard for Write/Edit/MultiEdit. Flags secrets being written into files.
// Copyright (c) 2026 Leak Shield Technologies LLC. MIT License.
import { readFileSync } from "node:fs";
import { scanSecrets } from "./lib/rules.mjs";

function emit(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: decision, // "ask"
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

const ti = input?.tool_input ?? {};
const filePath = ti.file_path ?? ti.path ?? "";

// Collect the new text across Write (content), Edit (new_string) and MultiEdit (edits[]).
let text = "";
if (typeof ti.content === "string") text += ti.content + "\n";
if (typeof ti.new_string === "string") text += ti.new_string + "\n";
if (Array.isArray(ti.edits)) {
  for (const e of ti.edits) if (e && typeof e.new_string === "string") text += e.new_string + "\n";
}

if (!text) process.exit(0);

let result = null;
try {
  result = scanSecrets(filePath, text);
} catch {
  process.exit(0); // never block normal work on an internal error
}

if (result) emit(result.decision, result.reason);
process.exit(0);
