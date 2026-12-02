import assert from "node:assert/strict";
import test from "node:test";

import { runCli } from "../src/cli.js";
import { formatHistoryReport } from "../src/history.js";
import {
  CONFIDENCE_KINDS,
  explainRule,
  formatExplanation,
  knownRuleIds,
  safeLink
} from "../src/remediation.js";
import {
  LAYER_LABELS,
  PROVIDER_RULES,
  formatReport,
  layerOfRule,
  sanitizeForTerminal,
  scanFileContent,
  scanText
} from "../src/scanner.js";

const ESC = String.fromCharCode(27);
const BEL = String.fromCharCode(7);
const opts = { runGitleaks: false };

// No real credential: values are built from repeated characters at test time.
const FAKE_GITHUB = `ghp_${"a1B2".repeat(10)}`;
const FAKE_DB_VALUE = "psspl@443e";

// Anything other than a newline (and the plain space) that a terminal could act on.
const hasControlChars = (text) => /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/.test(text);

function streams() {
  const out = { stdout: "", stderr: "" };
  return {
    out,
    stdout: { write: (chunk) => (out.stdout += chunk) },
    stderr: { write: (chunk) => (out.stderr += chunk) }
  };
}

test("every built-in rule has a curated explanation, so the catalog cannot drift from the scanner", () => {
  const known = new Set(knownRuleIds());
  for (const rule of PROVIDER_RULES) {
    assert.ok(known.has(rule.id), `${rule.id} is missing from the catalog`);
    const info = explainRule(rule.id);
    assert.equal(info.known, true);
    assert.equal(info.layer, "provider");
    assert.ok(info.rationale.length > 0);
    assert.ok(info.confidence.length > 0);
  }
  for (const id of [
    "generic-secret-assignment",
    "high-entropy-string",
    "hardcoded-dotenv-secret",
    "secret-file",
    "secret-file-env",
    "twilio-auth-token",
    "gcp-service-account-key",
    "k8s-secret-data"
  ]) {
    assert.equal(explainRule(id).known, true, id);
  }
});

test("findings carry their detection layer", () => {
  const layers = (path, text, extra = {}) => scanText(path, text, { ...opts, ...extra }).map((f) => [f.ruleId, f.layer]);

  assert.ok(layers("a.js", `const t = "${FAKE_GITHUB}";`).some(([id, layer]) => id === "github-pat" && layer === "provider"));
  assert.ok(
    layers("a.txt", `DB_PASS=${FAKE_DB_VALUE}`).some(([id, layer]) => id === "generic-secret-assignment" && layer === "generic")
  );
  const custom = { id: "acme-token", description: "Acme token", regex: /ACME-[0-9]{6}/, custom: true };
  assert.deepEqual(layers("a.js", "x = ACME-123456", { customRules: [custom] }), [["acme-token", "custom"]]);

  const file = scanFileContent(".env", null);
  assert.equal(file[0].layer, "secret-file");
  const dotenv = scanFileContent("a.js", `x = "${FAKE_DB_VALUE}"`, { dotenvSecrets: [FAKE_DB_VALUE], ...opts });
  assert.equal(dotenv.find((f) => f.ruleId === "hardcoded-dotenv-secret").layer, "dotenv");

  for (const layer of new Set(["provider", "custom", "generic", "entropy", "secret-file", "dotenv", "context"])) {
    assert.ok(LAYER_LABELS[layer], layer);
  }
  assert.equal(layerOfRule("k8s-secret-data"), "context");
  assert.equal(layerOfRule("anything-else"), "custom");
});

test("the commit report shows rule id, location and layer, and never the value", () => {
  const findings = scanFileContent("src/app.js", `const t = "${FAKE_GITHUB}";\nDB_PASS=${FAKE_DB_VALUE}`, opts);
  const report = formatReport({ findings, gitleaks: null });

  assert.match(report, /\[github-pat\] .*\(line 1, provider pattern\)/);
  assert.match(report, /\[generic-secret-assignment\] .*\(line 2, credential keyword\)/);
  assert.equal(report.includes(FAKE_GITHUB), false);
  assert.equal(report.includes(FAKE_DB_VALUE), false);
  assert.match(report, /No secret values are printed above/);

  const explain = formatExplanation(findings.map((f) => f.ruleId));
  assert.equal(explain.includes(FAKE_GITHUB), false);
  assert.equal(explain.includes(FAKE_DB_VALUE), false);
});

test("the commit report stays compact and lists each rule id once in the hint", () => {
  const one = { file: "a.js", line: 3, ruleId: "github-pat", description: "GitHub personal access token", layer: "provider" };
  const many = Array.from({ length: 12 }, (_, i) => ({ ...one, line: i + 1 }));
  const report = formatReport({ findings: many, gitleaks: null });
  const hint = report.split("\n").find((line) => line.startsWith("Details"));

  assert.equal(hint, "Details and rotation guidance (offline): gforge explain github-pat");
  // 12 finding lines plus a fixed-size header and footer, no explanation inline.
  assert.ok(report.split("\n").length <= 12 + 14, report);
  assert.equal(report.includes("Rotate:"), false);
});

test("bypass is the last resort in the commit report, not the primary remediation", () => {
  const report = formatReport({
    findings: [{ file: "a.js", line: 1, ruleId: "github-pat", description: "x", layer: "provider" }],
    gitleaks: null
  });
  const lines = report.split("\n");
  const bypass = lines.findIndex((line) => line.includes("--no-verify"));

  assert.equal(bypass, lines.length - 2, "the --no-verify line is the final line of guidance");
  assert.ok(lines.findIndex((line) => line.includes("Remove the secret")) < bypass);
  assert.ok(lines.findIndex((line) => line.includes("rotate it")) < bypass);
  assert.match(report, /rewriting history does not undo exposure/);
  assert.match(report, /gforge:allow/);
});

test("terminal control characters in paths, ids and descriptions cannot reach the output", () => {
  const evil = `a${ESC}[2J${ESC}]0;owned${BEL}b\r\nFAKE LINE.js`;
  const findings = [
    { file: evil, line: 1, ruleId: `x${ESC}[31my`, description: `desc${ESC}[0m\u202Eevil`, layer: "custom" }
  ];
  const report = formatReport({ findings, gitleaks: null });
  assert.equal(hasControlChars(report), false);
  assert.equal(report.includes("\u202E"), false);
  // The raw newline in the path did not start a forged line.
  assert.equal(report.split("\n").some((line) => line.startsWith("FAKE LINE")), false);

  const explained = formatExplanation([`bad${ESC}[31mid${BEL}\nINJECTED`]);
  assert.equal(hasControlChars(explained), false);
  assert.equal(explained.split("\n").some((line) => line.startsWith("INJECTED")), false);

  assert.equal(sanitizeForTerminal(`${ESC}[1;31mred${ESC}[0m`), "red");
  assert.equal(sanitizeForTerminal(`${ESC}]8;;https://evil.example${BEL}click${ESC}]8;;${BEL}`), "click");
});

test("links come from a fixed table and are always safe", () => {
  const seen = new Set();
  for (const id of knownRuleIds()) {
    const { provider } = explainRule(id);
    if (!provider?.link) continue;
    seen.add(provider.link);
    const url = new URL(provider.link);
    assert.equal(url.protocol, "https:", provider.link);
    assert.equal(url.search + url.hash + url.username + url.password + url.port, "", provider.link);
    assert.equal(safeLink(provider.link), provider.link);
  }
  assert.ok(seen.size > 10);

  for (const bad of [
    "http://github.com/settings/tokens",
    "https://github.com@evil.example/x",
    "https://evil.example/settings",
    "https://github.com:8443/settings",
    "https://github.com/settings?next=//evil.example",
    "https://github.com/settings#x",
    "javascript:alert(1)",
    `https://github.com/${ESC}[31m`,
    "https://github.com/a b",
    "",
    null
  ]) {
    assert.equal(safeLink(bad), null, String(bad));
  }
});

test("a link is never derived from untrusted content", () => {
  const hostile = "https://evil.example/steal";
  const unknown = explainRule(hostile);
  assert.equal(unknown.known, false);
  assert.equal(unknown.provider, null);
  const text = formatExplanation([hostile, "custom-looking-rule"]);
  assert.equal(text.includes("Link:"), false);
  // A finding's file name or description is never an input to explain at all.
  const findings = [{ file: hostile, line: 1, ruleId: "github-pat", description: hostile, layer: "provider" }];
  const links = formatExplanation(findings.map((f) => f.ruleId)).match(/https?:\/\/\S+/g) ?? [];
  assert.ok(links.length > 0);
  assert.ok(links.every((link) => link.startsWith("https://github.com/")));
});

test("explain deduplicates and sorts ids, so output is stable", () => {
  const a = formatExplanation(["github-pat", "aws-access-key-id", "github-pat"]);
  const b = formatExplanation(["aws-access-key-id", "github-pat"]);
  assert.equal(a, b);
  assert.equal(a.split("[github-pat]").length, 2);
  assert.ok(a.indexOf("[aws-access-key-id]") < a.indexOf("[github-pat]"));
  assert.equal(formatExplanation(), formatExplanation([]));
});

test("explain separates removal from rotation and explains the four confidence kinds", () => {
  const text = formatExplanation(["github-pat"]);
  assert.equal(CONFIDENCE_KINDS.length, 4);
  for (const label of ["Potential match", "Known local-secret match", "Offline structural validation", "Live verification"]) {
    assert.match(text, new RegExp(label));
  }
  assert.match(text, /does not do this and never contacts a provider/);
  assert.ok(text.indexOf("1. Remove it from the staged code") < text.indexOf("2. Rotate or revoke"));
  assert.ok(text.indexOf("2. Rotate or revoke") < text.indexOf("3. If it is a false positive"));
  assert.match(text, /Rewriting history removes a copy, not the exposure/);
  assert.ok(text.indexOf("gforge:allow") < text.indexOf("--no-verify"));
  assert.match(text, /Link: {7}https:\/\/github\.com\/settings\/tokens/);
});

test("`gforge explain` is read-only, offline and exits 0", async () => {
  const s = streams();
  const result = await runCli(["explain", "aws-access-key-id", "nope"], s);
  assert.equal(result.exitCode, 0);
  assert.equal(s.out.stderr, "");
  assert.match(s.out.stdout, /\[aws-access-key-id\]/);
  assert.match(s.out.stdout, /\[nope\] \(unknown rule\)/);

  const overview = streams();
  assert.equal((await runCli(["explain"], overview)).exitCode, 0);
  assert.match(overview.out.stdout, /Rules:/);
  assert.match(overview.out.stdout, /github-pat/);

  const help = streams();
  await runCli(["help"], help);
  assert.match(help.out.stdout, /explain/);
});

test("the history report points at explain without printing values", () => {
  const report = formatHistoryReport({
    ok: true,
    findings: [
      {
        file: "a.txt",
        line: 1,
        ruleId: "github-pat",
        description: "GitHub personal access token",
        commit: { sha: "0".repeat(40), time: 0 },
        inHead: false
      }
    ],
    scannedCount: 1,
    commitCount: 1,
    scope: "HEAD",
    allowlistedCount: 0
  });
  assert.match(report, /gforge explain <rule-id>/);
  assert.match(report, /rotate it first/);
});
