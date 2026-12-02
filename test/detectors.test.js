// Detector inventory + benchmark (issue #133).
//
// Every fixture token is assembled at runtime from a repeating alphabet rather
// than written out, so no well-formed credential sits in the repository and
// GitHub push protection has nothing to block.
//
// Print the measured table that DETECTORS.md publishes with:
//   GFORGE_BENCHMARK=1 node --test test/detectors.test.js
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { PROVIDER_RULES, scanText } from "../src/scanner.js";

const inventory = readFileSync(new URL("../DETECTORS.md", import.meta.url), "utf8");

// Rules that are context rules in scanText, not PROVIDER_RULES entries.
const CONTEXT_RULE_IDS = ["twilio-auth-token", "gcp-service-account-key", "k8s-secret-data"];
// The detectors added or changed under #133. They need the full fixture matrix.
const BATCH_133 = ["huggingface-token", "groq-api-key", "perplexity-api-key", "datadog-key"];

const repeatTo = (alphabet, length) => alphabet.repeat(Math.ceil(length / alphabet.length)).slice(0, length);

// Two independent fixture sets. "dev" is what the rules were written against;
// "heldout" uses different alphabets and wording and was never used to tune a
// regex, so a rule that only fits its own fixtures shows up as a recall drop.
function build(set) {
  const heldout = set === "heldout";
  const alnum = (n) => repeatTo(heldout ? "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe" : "abcdefghij0123456789", n);
  const hex = (n) => repeatTo(heldout ? "fedcba9876543210" : "0123456789abcdef", n);
  const upper = (n) => repeatTo(heldout ? "ZYXWVUTSRQP9876543210" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", n);
  const letters = (n) => repeatTo(heldout ? "QwErTyUiOpAsDfGhJkLzXcVbNm" : "abcdefghijklmnopqrstuvwxyzABCDEF", n);
  const out = [];
  const add = (kind, rule, text, path = "src/app.ts") => out.push({ set, kind, rule, text, path });

  // --- Established rules: one positive each, so the inventory's fixture column
  // is true for every provider rule rather than only the ones with a bespoke test.
  const existing = {
    "private-key": "-----BEGIN RSA PRIVATE KEY-----",
    "aws-access-key-id": `AKIA${upper(16)}`,
    "github-pat": `gh${"p"}_${alnum(36)}`,
    "github-fine-grained-pat": `github_pat_${alnum(40)}`,
    "gitlab-pat": `glpat-${alnum(20)}`,
    "slack-token": `xox${"b"}-${alnum(12)}`,
    "slack-app-token": `xapp-1-${alnum(12)}`,
    "slack-webhook": `https://hooks.slack.com/services/T${upper(8)}/B${upper(8)}/${alnum(24)}`,
    "stripe-secret-key": `sk_${"live"}_${alnum(24)}`,
    "google-api-key": `AIza${alnum(35)}`,
    "gcp-oauth-secret": `GOCSPX-${alnum(28)}`,
    "azure-storage-key": `AccountKey=${alnum(86)}==`,
    "azure-entra-client-secret": `${alnum(5)}~${alnum(34)}`,
    "twilio-api-key": `AC${hex(32)}`,
    "vonage-api-secret": `api_secret=${alnum(16)}`,
    "sendgrid-key": `SG.${alnum(22)}.${alnum(43)}`,
    "mailgun-key": `key-${alnum(32)}`,
    "mailchimp-key": `${hex(32)}-us12`,
    "npm-token": `npm_${alnum(36)}`,
    "pypi-token": `pypi-AgEIcHlwaS${alnum(60)}`,
    "openai-key": `sk-proj-${alnum(40)}`,
    "anthropic-key": `sk-ant-api03-${alnum(40)}`,
    "digitalocean-token": `dop_v1_${hex(64)}`,
    "doppler-token": `dp.pt.${alnum(44)}`,
    "shopify-token": `shp${"at"}_${hex(32)}`,
    "square-token": `sq0atp-${alnum(22)}`,
    "telegram-bot-token": `123456789:AA${alnum(33)}`,
    "vault-token": `hv${"s"}.${alnum(28)}`,
    "atlassian-api-token": `ATATT${3}${alnum(26)}`,
    "databricks-token": `dap${"i"}${hex(32)}`,
    "postman-api-key": `PMA${"K"}-${hex(24)}-${hex(34)}`,
    "grafana-token": `gls${"a"}_${alnum(32)}_${hex(8)}`,
    "linear-api-key": `lin_ap${"i"}_${alnum(40)}`,
    "supabase-service-key": `sb${"p"}_${hex(40)}`,
    "newrelic-key": `NRA${"K"}-${upper(27)}`,
    "sentry-auth-token": `sntry${"s"}_${alnum(36)}`,
    "flyio-token": `fm${2}_${alnum(44)}`,
    "terraform-cloud-token": `${alnum(14)}.atlasv${1}.${alnum(64)}`,
    jwt: `eyJ${alnum(20)}.eyJ${alnum(20)}.${alnum(20)}`,
    "basic-auth-url": `postgres://app:${alnum(12)}@db.internal/app`
  };
  for (const [id, token] of Object.entries(existing)) add("positive", id, `const v = "${token}";`);

  // --- Hugging Face: current `hf_` and legacy `api_org_`.
  const hf = `hf_${letters(34)}`;
  const hfLegacy = `api_org_${letters(34)}`;
  add("positive", "huggingface-token", `HF_TOKEN=${hf}`, "config.env");
  add("positive", "huggingface-token", `HF_TOKEN=${hf}`, "docs/setup.md");
  add("positive", "huggingface-token", `login(token="${hf}")`, "train.py");
  add("positive", "huggingface-token", `HUGGINGFACE_ORG_TOKEN=${hfLegacy}`, "config.env");
  add("near-miss", "huggingface-token", `HF_TOKEN=hf_${letters(33)}`);
  add("near-miss", "huggingface-token", `HF_TOKEN=hf_${letters(35)}`);
  add("near-miss", "huggingface-token", `HF_TOKEN=hf_${letters(17)}7${letters(16)}`);
  add("near-miss", "huggingface-token", `ORG=api_org_${letters(33)}`);
  add("near-miss", "huggingface-token", `const k = "shelf_${letters(34)}";`);
  add("placeholder", "huggingface-token", `HF_TOKEN=hf_${"x".repeat(34)}`, "README.txt");
  add("placeholder", "huggingface-token", "HF_TOKEN=hf_your_token_here", "README.txt");
  add("ordinary", "huggingface-token", `import { pipeline } from "@huggingface/transformers"; const hf_model = "bert-base-uncased";`);
  add("ordinary", "huggingface-token", `from huggingface_hub import hf_hub_download  # hf_hub_download`, "train.py");

  // --- Groq.
  const groq = `gsk_${alnum(52)}`;
  add("positive", "groq-api-key", `GROQ_API_KEY=${groq}`, "config.env");
  add("positive", "groq-api-key", `GROQ_API_KEY=${groq}`, "docs/setup.md");
  add("positive", "groq-api-key", `const client = new Groq({ apiKey: "${groq}" });`);
  add("near-miss", "groq-api-key", `GROQ_API_KEY=gsk_${alnum(51)}`);
  add("near-miss", "groq-api-key", `GROQ_API_KEY=gsk_${alnum(53)}`);
  add("near-miss", "groq-api-key", `const x = "xgsk_${alnum(52)}";`);
  add("placeholder", "groq-api-key", `GROQ_API_KEY=gsk_${"X".repeat(52)}`, "README.txt");
  add("placeholder", "groq-api-key", "GROQ_API_KEY=gsk_<your-key>", "README.txt");
  add("ordinary", "groq-api-key", `groq.chat.completions.create({ model: "llama-3.3-70b-versatile" });`);

  // --- Perplexity.
  const pplx = `pplx-${alnum(48)}`;
  add("positive", "perplexity-api-key", `PERPLEXITY_API_KEY=${pplx}`, "config.env");
  add("positive", "perplexity-api-key", `PERPLEXITY_API_KEY=${pplx}`, "dist/bundle.js");
  add("positive", "perplexity-api-key", `headers = {"Authorization": "Bearer ${pplx}"}`, "client.py");
  add("near-miss", "perplexity-api-key", `PERPLEXITY_API_KEY=pplx-${alnum(47)}`);
  add("near-miss", "perplexity-api-key", `PERPLEXITY_API_KEY=pplx-${alnum(49)}`);
  add("near-miss", "perplexity-api-key", `const m = "pplx-70b-online"; // model id`);
  add("placeholder", "perplexity-api-key", `PERPLEXITY_API_KEY=pplx-${"0".repeat(48)}`, "README.txt");
  add("ordinary", "perplexity-api-key", `fetch("https://api.perplexity.ai/chat/completions", { method: "POST" });`);

  // --- Datadog: bare hex, so only the paired-field form counts.
  const ddApi = hex(32);
  const ddApp = hex(40);
  add("positive", "datadog-key", `DD_API_KEY=${ddApi}`, "config.env");
  add("positive", "datadog-key", `DD_APP_KEY=${ddApp}`, "config.env");
  add("positive", "datadog-key", `DATADOG_API_KEY=${ddApi}`, "docs/setup.md");
  add("positive", "datadog-key", `os.environ["DD_API_KEY"] = "${ddApi}"`, "agent.py");
  add("positive", "datadog-key", `"DD_APP_KEY": "${ddApp}"`, "settings.json");
  add("near-miss", "datadog-key", `DD_API_KEY=${hex(31)}`);
  add("near-miss", "datadog-key", `DD_API_KEY=${hex(33)}`);
  add("near-miss", "datadog-key", `DD_APP_KEY=${hex(41)}`);
  add("near-miss", "datadog-key", `DD_API_KEY=${"g".repeat(32)}`);
  add("near-miss", "datadog-key", `XDD_API_KEY=${ddApi}`);
  add("placeholder", "datadog-key", `DD_API_KEY=${"0".repeat(32)}`, "README.txt");
  add("placeholder", "datadog-key", `DD_APP_KEY=${"f".repeat(40)}`, "README.txt");
  add("ordinary", "datadog-key", "DD_SITE=datadoghq.com");
  add("ordinary", "datadog-key", "const apiKey = process.env.DD_API_KEY;");
  add("ordinary", "datadog-key", `const etag = "${ddApi}"; // md5 of the body, no Datadog context`);
  add("ordinary", "datadog-key", `commit ${ddApp}`, "CHANGELOG.txt");

  // --- Evasion: realistic wrappers the rule must still see.
  const wrap = (rule, token) => {
    add("evasion", rule, `curl -H "Authorization: Bearer ${token}" https://example.com`, "deploy.sh");
    add("evasion", rule, `{"credential":"${token}"}`, "settings.json");
    add("evasion", rule, `${"a ".repeat(3000)}${token}`, "bundle.js");
    add("evasion", rule, `first line\r\n${token}\r\nlast line`, "windows.txt");
  };
  wrap("huggingface-token", hf);
  wrap("groq-api-key", groq);
  wrap("perplexity-api-key", pplx);
  add("evasion", "datadog-key", `export DD_API_KEY=${ddApi}`, "deploy.sh");
  add("evasion", "datadog-key", `DD_APP_KEY: "${ddApp}"`, "values.yaml");
  add("evasion", "datadog-key", `${"a ".repeat(3000)}DD_API_KEY=${ddApi}`, "bundle.js");

  // --- Known misses: obfuscation a per-line regex does not see. Decoding is
  // owned by #119; these are pinned so the limitation stays visible and is not
  // counted in recall.
  const b64 = (text) => Buffer.from(text).toString("base64");
  add("known-miss", "huggingface-token", `const t = "hf_" + "${letters(34)}";`);
  add("known-miss", "groq-api-key", `const t = "${b64(groq)}";`);
  add("known-miss", "perplexity-api-key", `const t = "pplx-" + "${alnum(48)}";`);
  add("known-miss", "datadog-key", `const k = "DD_API" + "_KEY=${ddApi}";`);
  return out;
}

const SAMPLES = { dev: build("dev"), heldout: build("heldout") };
const POSITIVE_KINDS = new Set(["positive", "evasion"]);
const NEGATIVE_KINDS = new Set(["near-miss", "placeholder", "ordinary"]);

const findingsFor = (sample, exclude) =>
  scanText(sample.path, sample.text, { runGitleaks: false })
    .map((f) => f.ruleId)
    .filter((id) => !exclude.has(id));

// The heuristic layers (generic keyword assignment, entropy, .env cross-reference)
// flag almost any credential-looking assignment, including a truncated token, so
// they would mask what the provider rules themselves do. Detector quality is
// therefore measured at the provider layer, with the any-layer view alongside:
//   any      - flagged by any rule (what the commit hook acts on)
//   provider - flagged by a provider/context rule
//   attributed - flagged by the expected rule, which is what a report names
// Precision is over provider-layer flags: TP / (TP + flagged negatives).
const HEURISTIC_IDS = new Set(["generic-secret-assignment", "high-entropy-string", "hardcoded-dotenv-secret"]);

function measure(samples, exclude = new Set()) {
  const m = { positives: 0, any: 0, provider: 0, attributed: 0, negatives: 0, fpAny: 0, fpProvider: 0 };
  for (const sample of samples) {
    const ids = findingsFor(sample, exclude);
    const providerIds = ids.filter((id) => !HEURISTIC_IDS.has(id));
    if (POSITIVE_KINDS.has(sample.kind)) {
      m.positives += 1;
      if (ids.length > 0) m.any += 1;
      if (providerIds.length > 0) m.provider += 1;
      if (ids.includes(sample.rule)) m.attributed += 1;
    } else if (NEGATIVE_KINDS.has(sample.kind)) {
      m.negatives += 1;
      if (ids.length > 0) m.fpAny += 1;
      if (providerIds.length > 0) m.fpProvider += 1;
    }
  }
  m.precision = m.provider + m.fpProvider === 0 ? 1 : m.provider / (m.provider + m.fpProvider);
  return m;
}

const pct = (n, d) => `${((100 * n) / d).toFixed(1)}%`;

function benchmarkTable() {
  const before = new Set(BATCH_133);
  const rows = [
    "| Set | Rules | Positives | Recall, any layer | Recall, provider rules | Recall, expected rule | Negatives | False positives, any layer | False positives, provider rules | Provider precision |",
    "|---|---|---|---|---|---|---|---|---|---|"
  ];
  for (const set of ["dev", "heldout"]) {
    for (const [label, exclude] of [["before #133", before], ["after #133", new Set()]]) {
      const m = measure(SAMPLES[set], exclude);
      rows.push(
        `| ${set} | ${label} | ${m.positives} | ${pct(m.any, m.positives)} | ${pct(m.provider, m.positives)} | ` +
          `${pct(m.attributed, m.positives)} | ${m.negatives} | ${m.fpAny} | ${m.fpProvider} | ${(100 * m.precision).toFixed(1)}% |`
      );
    }
  }
  return rows;
}

if (process.env.GFORGE_BENCHMARK) console.log(benchmarkTable().join("\n"));

const ruleRegex = (id) => PROVIDER_RULES.find((rule) => rule.id === id).regex;

test("inventory: every detector has exactly one row, and no row is stale", () => {
  const rows = inventory
    .split("\n")
    .filter((line) => line.startsWith("| `"))
    .map((line) => line.split("|").map((cell) => cell.trim()));
  const ids = rows.map((cells) => cells[1].replaceAll("`", ""));
  const expected = [...PROVIDER_RULES.map((rule) => rule.id), ...CONTEXT_RULE_IDS];

  assert.deepEqual([...ids].sort(), [...expected].sort());
  assert.equal(new Set(ids).size, ids.length, "duplicate inventory row");
  for (const cells of rows) {
    // id, variants, reference, limitations, fixtures, owner
    assert.equal(cells.length, 8, `row ${cells[1]} must have six columns`);
    for (const cell of cells.slice(2, 7)) assert.ok(cell.length > 0, `row ${cells[1]} has an empty column`);
  }
});

test("inventory: the published benchmark table matches the measured one", () => {
  for (const row of benchmarkTable()) {
    assert.ok(inventory.includes(row), `DETECTORS.md is stale; rerun GFORGE_BENCHMARK=1 and paste: ${row}`);
  }
});

test("inventory: every provider rule has a benchmark positive in both sets", () => {
  for (const set of ["dev", "heldout"]) {
    for (const rule of PROVIDER_RULES) {
      const has = SAMPLES[set].some((s) => s.kind === "positive" && s.rule === rule.id);
      assert.ok(has, `${rule.id} has no ${set} positive`);
    }
  }
});

test("#133: each added detector has positives, near misses, placeholders, ordinary code and evasion cases", () => {
  for (const id of BATCH_133) {
    for (const kind of ["positive", "near-miss", "placeholder", "ordinary", "evasion", "known-miss"]) {
      for (const set of ["dev", "heldout"]) {
        assert.ok(
          SAMPLES[set].some((s) => s.rule === id && s.kind === kind),
          `${id} lacks a ${kind} fixture in ${set}`
        );
      }
    }
  }
});

test("#133: each added detector fires on its positives and evasion wrappers", () => {
  for (const set of ["dev", "heldout"]) {
    for (const sample of SAMPLES[set]) {
      if (!BATCH_133.includes(sample.rule) || !POSITIVE_KINDS.has(sample.kind)) continue;
      assert.ok(findingsFor(sample, new Set()).includes(sample.rule), `${sample.rule} must fire (${set}, ${sample.kind}) in ${sample.path}`);
    }
  }
});

test("#133: each added detector stays quiet on near misses, placeholders and ordinary code", () => {
  for (const set of ["dev", "heldout"]) {
    for (const sample of SAMPLES[set]) {
      if (!BATCH_133.includes(sample.rule) || !NEGATIVE_KINDS.has(sample.kind)) continue;
      assert.ok(!findingsFor(sample, new Set()).includes(sample.rule), `${sample.rule} must not fire (${set}, ${sample.kind}): ${sample.text.slice(0, 60)}`);
    }
  }
});

test("#133: known obfuscation is a documented miss for the specific rule, not a silent one", () => {
  // Concatenation and base64 are decoding's job (#119). If a rule ever starts
  // catching these, move the sample to "evasion" and update DETECTORS.md.
  for (const sample of SAMPLES.dev.concat(SAMPLES.heldout)) {
    if (sample.kind !== "known-miss") continue;
    assert.ok(!findingsFor(sample, new Set()).includes(sample.rule), `${sample.rule} now catches a known miss`);
  }
});

test("#133: pathological lines are scanned in bounded time", () => {
  const long = 200_000;
  const hostile = {
    "huggingface-token": [`hf_${"a".repeat(long)}`, "hf_".repeat(long / 3), "api_org_".repeat(long / 8), `hf_${"x".repeat(33)}`.repeat(long / 36)],
    "groq-api-key": [`gsk_${"a".repeat(long)}`, "gsk_".repeat(long / 4), `gsk_${"7".repeat(51)}`.repeat(long / 55)],
    "perplexity-api-key": [`pplx-${"a".repeat(long)}`, "pplx-".repeat(long / 5), `pplx-${"7".repeat(47)}`.repeat(long / 52)],
    "datadog-key": [`DD_API_KEY=${"a".repeat(long)}`, "DD_API_KEY=".repeat(long / 11), `DD_API_KEY=${"a".repeat(31)}`.repeat(long / 42), `DD_API_KEY = "${"0".repeat(long)}`]
  };
  for (const [id, lines] of Object.entries(hostile)) {
    for (const line of lines) {
      const started = performance.now();
      ruleRegex(id).test(line);
      const elapsed = performance.now() - started;
      assert.ok(elapsed < 500, `${id} took ${elapsed.toFixed(0)}ms on a ${line.length}-char line`);
    }
  }
});

test("#133: the new rules add recall and attribution without adding provider-layer false positives", () => {
  for (const set of ["dev", "heldout"]) {
    const before = measure(SAMPLES[set], new Set(BATCH_133));
    const after = measure(SAMPLES[set]);
    assert.ok(after.attributed > before.attributed, `${set}: attribution must improve`);
    assert.ok(after.provider > before.provider, `${set}: provider-layer recall must improve`);
    assert.ok(after.any >= before.any, `${set}: any-layer recall must not drop`);
    assert.ok(after.fpAny <= before.fpAny, `${set}: any-layer false positives must not rise`);
    assert.equal(after.fpProvider, 0, `${set}: provider rules must stay clean on the negatives`);
    // Every positive is attributed to its own rule.
    assert.equal(after.attributed, after.positives, `${set}: some positive is not attributed to its rule`);
  }
});
