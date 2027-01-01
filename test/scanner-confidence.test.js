import assert from "node:assert/strict";
import { Socket } from "node:net";
import test from "node:test";

import { scanFileContent, scanText } from "../src/scanner.js";

const file = "config/settings.ini";
const options = { entropy: false };
const provider = ["AK", "IA", "AB28".repeat(4)].join("");
const assignment = ["database_password", JSON.stringify(["violet", 432, "River", 78].join("!"))].join("=");
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const header = encode({ alg: "HS256" });
const payload = encode({ sub: "local fixture" });
const signature = Buffer.alloc(32, 7).toString("base64url");
const compact = (...parts) => parts.join(".");
const valid = compact(header, payload, signature);

test("both paths retain source, order and fixed redacted evidence offline", t => {
  const reject = () => assert.fail("unexpected network access");
  const fetch = t.mock.method(globalThis, "fetch", reject);
  const connect = t.mock.method(Socket.prototype, "connect", reject);
  const content = ["", provider, assignment, valid].join("\r\n");
  const expected = [
    { file, line: 2, ruleId: "aws-access-key-id", description: "AWS access key ID",
      confidence: { reasons: ["provider-shape"] } },
    { file, line: 3, ruleId: "generic-secret-assignment",
      description: "hardcoded value assigned to a credential keyword",
      confidence: { reasons: ["credential-key-context"] } },
    { file, line: 4, ruleId: "jwt", description: "JSON Web Token",
      confidence: { reasons: ["provider-shape", "jwt-structure"] } }
  ];
  for (const scan of [scanText, scanFileContent]) {
    assert.deepEqual(scan(file, content, options), expected);
    assert.deepEqual(scan(file, content, options), expected);
  }
  assert.equal(fetch.mock.callCount() + connect.mock.callCount(), 0);
});

test("invalid or oversized JWTs retain shape evidence and incomplete inputs retain thresholds", () => {
  for (const value of [
    compact(encode({ typ: "JWT" }), payload, signature),
    compact(header, payload + "A", signature),
    compact(header, payload, "A".repeat(13)),
    compact(header, encode({ sub: "x".repeat(17000) }), signature)
  ]) {
    assert.deepEqual(scanText(file, value, options), [{
      file, line: 1, ruleId: "jwt", description: "JSON Web Token",
      confidence: { reasons: ["provider-shape"] }
    }]);
  }
  assert.deepEqual(scanText(file, compact(header, payload), options), []);
  assert.deepEqual(scanText(file, provider.slice(0, -1), options), []);
});

test("custom rules, inline allowances and heuristic filters remain independent", () => {
  const custom = { id: "local", description: "Local rule", regex: /marker/ };
  const content = [provider, assignment, "marker", provider + " # gforge:allow"].join("\n");
  for (const path of ["README.md", ".env.example", file]) {
    const findings = scanFileContent(path, content, {
      ...options, generic: path !== file, customRules: [custom]
    });
    assert.deepEqual(findings.map(f => f.ruleId), ["aws-access-key-id", "local"]);
    assert.deepEqual(findings[1], { file: path, line: 3, ruleId: custom.id, description: custom.description });
  }
});
