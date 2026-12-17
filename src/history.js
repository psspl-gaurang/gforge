// `gforge history`: scan a repository's existing commit history for secrets
// that were committed before GForge was installed - the commit hook only ever
// sees what is staged next, so anything already in history is invisible to it
// (issue #88).
//
// Every past VERSION of every file is scanned once, not every commit's whole
// tree: a blob is content-addressed, so one unchanged across a thousand
// commits is one scan. Each finding is attributed to the commit that first
// introduced that version, which is the commit that leaked it.
//
// The per-file checks are the commit hook's own (scanFileContent), so the two
// cannot disagree about what counts as a leak. Never prints a matched value.

import { spawnSync } from "node:child_process";

import {
  INLINE_ALLOW,
  decodeBlob,
  isPathAllowlisted,
  loadAllowlist,
  loadCustomRules,
  loadDotenvSecrets,
  scanFileContent
} from "./scanner.js";

// Larger versions are reported by name rather than scanned, so a vendored
// dump or binary cannot make the scan unbounded - and nothing is skipped
// silently.
export const HISTORY_MAX_BLOB_BYTES = 10 * 1024 * 1024;
// Bounds the memory one `git cat-file --batch` call can return.
const BATCH_BYTES = 64 * 1024 * 1024;
// Regular files, plus symlinks (120000): a link's "content" is its target
// text, and the commit hook scans that too - `git show :path` returns it - so
// leaving links out would make the two scans disagree. Gitlinks (160000) point
// at another repository's commit and carry no content here.
const SCANNABLE_MODES = new Set(["100644", "100755", "120000"]);
const MISSING_BLOB = "0".repeat(40);

// Every git call shares these. GIT_NO_LAZY_FETCH stops a partial clone from
// downloading every historical blob from its remote the moment one is read -
// unavailable objects are reported instead. The flags neutralise user config
// that would otherwise change what `git log` prints: log.showSignature mixes
// GPG output into stdout, and log.showRoot=false hides the root commit's files.
function git(cwd, args, input) {
  const result = spawnSync("git", args, {
    cwd,
    input,
    env: { ...process.env, GIT_NO_LAZY_FETCH: "1" },
    maxBuffer: 1024 * 1024 * 1024,
    stdio: ["pipe", "pipe", "pipe"]
  });
  if (result.error) throw result.error;
  return result;
}

function gitText(cwd, args) {
  const result = git(cwd, args);
  return result.status === 0 ? result.stdout.toString("utf8").trim() : null;
}

// Walks the history once, oldest first, and records the first commit that
// introduced each (version, path). --topo-order rather than date order: commit
// dates can run backwards after a rebase or on a skewed clock, and attribution
// must follow ancestry, not timestamps. -m includes merges, so content that
// first appears in a merge resolution is not missed.
//
// Output with -z is a stream of NUL-terminated tokens: "\x01<sha> <time>"
// headers, then ":<meta>" / "<path>" pairs. It is parsed as a state machine
// rather than split on "\x01", because a path may legally contain that byte
// and must not be able to desynchronise the parse.
export function parseRawLog(output) {
  const commits = [];
  const introduced = new Map();
  const tokens = output.split("\0");
  let current = null;

  for (let i = 0; i < tokens.length; i += 1) {
    const entry = tokens[i].replace(/^\n+/, "");
    if (entry.startsWith("\x01")) {
      const [sha, time] = entry.slice(1).split(" ");
      if (!current || current.sha !== sha) {
        // -m prints a merge once per parent; it is still one commit.
        current = { sha, time: Number(time) * 1000, index: commits.length };
        commits.push(current);
      }
      continue;
    }
    if (!entry.startsWith(":") || !current) continue;

    const path = tokens[i + 1];
    i += 1; // the path is consumed verbatim, whatever bytes it holds
    if (path === undefined) break;

    // ":<old mode> <new mode> <old sha> <new sha> <status>"
    const [, newMode, , blob, status] = entry.slice(1).split(" ");
    if (status === "D" || blob === MISSING_BLOB || !SCANNABLE_MODES.has(newMode)) continue;

    const key = `${blob}\0${path}`;
    if (!introduced.has(key)) introduced.set(key, { blob, path, commit: current });
  }

  return { commits, versions: [...introduced.values()] };
}

// "<sha> blob <size>" or "<sha> missing", one per line.
function readSizes(cwd, blobs) {
  const sizes = new Map();
  if (blobs.length === 0) return sizes;
  const result = git(cwd, ["cat-file", "--batch-check"], `${blobs.join("\n")}\n`);
  if (result.status !== 0) return null;
  for (const line of result.stdout.toString("utf8").split("\n")) {
    const [sha, type, size] = line.split(" ");
    if (sha && type === "blob") sizes.set(sha, Number(size));
  }
  return sizes;
}

// One `git cat-file --batch` reply: "<sha> <type> <size>\n<content>\n" per
// object, or "<sha> missing\n". A record counts only when it is COMPLETE - its
// content and the newline after it are both present. A dying git leaves the
// last header with part of its body or none, and Buffer.subarray clamps
// silently, so without this check a truncated blob would be scanned as if it
// were whole.
function parseBatchOutput(output, contents, missing) {
  let offset = 0;
  while (offset < output.length) {
    const headerEnd = output.indexOf(0x0a, offset);
    if (headerEnd === -1) break;
    const [sha, type, size] = output.subarray(offset, headerEnd).toString("utf8").split(" ");
    if (type === "missing" || size === undefined) {
      if (type === "missing") missing.add(sha);
      offset = headerEnd + 1;
      continue;
    }
    const start = headerEnd + 1;
    const end = start + Number(size);
    if (!(end < output.length) || output[end] !== 0x0a) break; // truncated: git died here
    if (type === "blob") contents.set(sha, output.subarray(start, end));
    offset = end + 1;
  }
}

// How many times one batch is re-read after git dies in it. Each retry drops the
// object git died on, so the loop always ends; the cap keeps a wholly damaged
// pack from spawning a process per object.
const BATCH_RETRY_LIMIT = 16;

// Reads ONE batch of blobs; the caller sizes it. `git cat-file --batch` exits
// at the first object whose body it cannot read (a damaged loose object or
// pack entry - `--batch-check` only reads headers, so such a blob still got a
// size). Returning nothing then threw away every blob already streamed and
// reported the whole run as "a partial clone", with exit 0. Instead: keep what
// arrived, record the object git died on as unreadable, and read the rest again.
function readContents(cwd, blobs) {
  const contents = new Map();
  const unreadable = new Set();
  let pending = blobs;

  for (let attempt = 0; pending.length > 0; attempt += 1) {
    const result = git(cwd, ["cat-file", "--batch"], `${pending.join("\n")}\n`);
    const missing = new Set();
    parseBatchOutput(result.stdout, contents, missing);
    if (result.status === 0) break;

    const failedAt = pending.findIndex((sha) => !contents.has(sha) && !missing.has(sha));
    if (failedAt === -1) break;
    unreadable.add(pending[failedAt]);
    pending = pending.slice(failedAt + 1);
    if (attempt + 1 >= BATCH_RETRY_LIMIT) {
      for (const sha of pending) unreadable.add(sha); // not vouched for, so not called clean
      break;
    }
  }
  return { contents, unreadable };
}

// Groups versions into runs whose distinct blobs total at most `limit` bytes
// (a single blob larger than that gets a run of its own), so only one run's
// content is ever held at once. Order is preserved; a blob shared by versions
// in different runs is simply read again rather than cached for the whole scan.
export function chunkVersions(versions, sizes, limit) {
  const runs = [];
  let run = [];
  let blobs = new Set();
  let bytes = 0;

  for (const version of versions) {
    const size = sizes.get(version.blob);
    const extra = blobs.has(version.blob) ? 0 : size;
    if (run.length > 0 && bytes + extra > limit) {
      runs.push(run);
      run = [];
      blobs = new Set();
      bytes = 0;
    }
    run.push(version);
    if (!blobs.has(version.blob)) {
      blobs.add(version.blob);
      bytes += size;
    }
  }
  if (run.length > 0) runs.push(run);
  return runs;
}

// "(version, path)" pairs at HEAD, so each finding can say whether the leak is
// still in the current tree or exists only in history - the difference between
// "remove it now" and "it is already out there".
function versionsAtHead(cwd) {
  const result = git(cwd, ["ls-tree", "-r", "-z", "--full-tree", "HEAD"]);
  const present = new Set();
  if (result.status !== 0) return present;
  for (const entry of result.stdout.toString("utf8").split("\0")) {
    const tab = entry.indexOf("\t");
    if (tab === -1) continue;
    const [, , blob] = entry.slice(0, tab).split(" ");
    present.add(`${blob}\0${entry.slice(tab + 1)}`);
  }
  return present;
}

export function scanHistory(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const all = Boolean(options.all);
  const useAllowlist = options.allowlist !== false;

  const root = gitText(cwd, ["rev-parse", "--show-toplevel"]);
  if (!root) return { ok: false, error: "not inside a git repository" };

  const scope = all ? "all refs" : "HEAD";
  const base = { ok: true, root, scope, commitCount: 0, scannedCount: 0, findings: [], customRuleErrors: [] };
  if (!all && gitText(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]) === null) {
    return { ...base, empty: true };
  }

  const log = git(root, [
    // `-m` alone is governed by log.diffMerges since git 2.32: under `combined`
    // or `dense-combined` a merge prints `::`-prefixed entries this parser does
    // not read, and under `off` it prints none - either way a secret that first
    // appears in a merge resolution was silently missed. Pinned per invocation;
    // older gits ignore the unknown key and `-m` keeps its old meaning.
    "-c",
    "log.diffMerges=separate",
    "log",
    "--topo-order",
    "--reverse",
    "-m",
    "--root",
    "--raw",
    "--no-abbrev",
    "--no-renames",
    "--no-color",
    "--no-show-signature",
    "-z",
    "--format=%x01%H %ct",
    all ? "--all" : "HEAD",
    "--"
  ]);
  if (log.status !== 0) {
    return { ok: false, error: log.stderr.toString("utf8").trim() || "git log failed" };
  }

  const { commits, versions } = parseRawLog(log.stdout.toString("utf8"));
  const blobs = [...new Set(versions.map((v) => v.blob))];
  const sizes = readSizes(root, blobs);
  if (sizes === null) return { ok: false, error: "could not inspect Git object sizes" };
  const atHead = all || gitText(root, ["rev-parse", "--verify", "--quiet", "HEAD"]) ? versionsAtHead(root) : new Set();

  const allowlist = useAllowlist ? (options.allowlistPatterns ?? loadAllowlist(root)) : [];
  const dotenvSecrets = options.dotenvSecrets ?? loadDotenvSecrets(root);
  const pack = options.customRules ? { rules: options.customRules, errors: [] } : loadCustomRules(options.home);

  const findings = [];
  const allowlisted = [];
  const oversized = [];
  const unavailable = [];
  const unreadable = [];
  let scannedCount = 0;
  let inlineSuppressedCount = 0;

  const scanOptions = { dotenvSecrets, customRules: pack.rules };
  const record = (version, fileFindings) => {
    const inHead = atHead.has(`${version.blob}\0${version.path}`);
    for (const finding of fileFindings) findings.push({ ...finding, commit: version.commit, inHead });
  };
  // The filename rules (.env, id_rsa, *.p12, ...) need only the path, which
  // `git log --raw` already gave us. A version whose content cannot be scanned
  // is still a finding by name, exactly as the commit hook treats a staged file
  // it cannot read - and nothing is read or downloaded to say so.
  const recordByNameOnly = (version) => record(version, scanFileContent(version.path, null, scanOptions));

  const toScan = [];
  const notLocal = []; // no object locally at all (a partial clone), known before anything is read
  for (const version of versions) {
    if (isPathAllowlisted(version.path, allowlist)) {
      allowlisted.push(version);
    } else if (!sizes.has(version.blob)) {
      unavailable.push(version);
      notLocal.push(version);
    } else if (sizes.get(version.blob) > HISTORY_MAX_BLOB_BYTES) {
      oversized.push({ ...version, size: sizes.get(version.blob) });
    } else {
      toScan.push(version);
    }
  }

  // Content is read and released one bounded run at a time, so memory follows
  // the batch size rather than the total size of history (issue #134).
  const batchBytes = options.batchBytes ?? BATCH_BYTES;
  for (const run of chunkVersions(toScan, sizes, batchBytes)) {
    const { contents, unreadable: damaged } = readContents(root, [...new Set(run.map((v) => v.blob))]);
    options.onBatch?.({ versions: run.length, blobs: contents.size });

    for (const version of run) {
      const raw = contents.get(version.blob);
      if (raw === undefined) {
        (damaged.has(version.blob) ? unreadable : unavailable).push(version);
        recordByNameOnly(version);
        continue;
      }

      scannedCount += 1;
      const content = decodeBlob(raw);
      const fileFindings = scanFileContent(version.path, content, {
        ...scanOptions,
        // An audit must not be blindable by the repository being audited.
        ignoreInlineAllow: !useAllowlist
      });
      record(version, fileFindings);

      // Inline markers are honoured by default, as the commit hook honours them,
      // but what they hid is counted: a suppressed finding is not a clean line.
      // Counted as findings, not markers - a marker with nothing behind it is
      // not worth a caveat - and only for content that carries one at all.
      if (useAllowlist && INLINE_ALLOW.test(content)) {
        const unsuppressed = scanFileContent(version.path, content, { ...scanOptions, ignoreInlineAllow: true });
        inlineSuppressedCount += Math.max(0, unsuppressed.length - fileFindings.length);
      }
    }
  }

  for (const version of [...oversized, ...notLocal]) recordByNameOnly(version);

  findings.sort(
    (a, b) => a.commit.index - b.commit.index || a.file.localeCompare(b.file) || a.line - b.line
  );

  return {
    ...base,
    commitCount: commits.length,
    scannedCount,
    findings,
    allowlistedCount: allowlisted.length,
    oversized,
    unavailableCount: unavailable.length,
    // Objects that Git advertised but could not read are reported separately.
    unreadable,
    inlineSuppressedCount,
    shallow: gitText(root, ["rev-parse", "--is-shallow-repository"]) === "true",
    customRuleErrors: pack.errors
  };
}

// git accepts committer timestamps far outside what a Date can hold, and
// toISOString() throws on those - which lost the whole report to one crafted
// commit. The commit is still listed; only its date is unknown.
function formatCommitDate(time) {
  if (!Number.isFinite(time)) return "unknown-date";
  const year = new Date(time).getUTCFullYear();
  if (!Number.isInteger(year) || year < 0 || year > 9999) return "unknown-date";
  return new Date(time).toISOString().slice(0, 10);
}

const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
const LIST_LIMIT = 10;

export function isHistoryIncomplete(result) {
  return result.shallow === true ||
    result.unavailableCount > 0 ||
    result.oversized?.length > 0 ||
    result.unreadable?.length > 0 ||
    result.customRuleErrors?.length > 0;
}

export function formatHistoryReport(result) {
  if (!result.ok) return `gforge history: ${result.error}\n`;
  if (result.empty) {
    return "gforge history: the current branch has no commits yet - nothing to scan. Use --all to scan every ref.\n";
  }

  const lines = [];
  const byCommit = new Map();
  for (const finding of result.findings) {
    if (!byCommit.has(finding.commit.sha)) byCommit.set(finding.commit.sha, []);
    byCommit.get(finding.commit.sha).push(finding);
  }

  if (result.findings.length > 0) {
    lines.push(
      `GForge history scan - ${plural(result.findings.length, "potential secret")} in ${plural(byCommit.size, "commit")}`,
      ""
    );
    for (const [sha, findings] of byCommit) {
      const date = formatCommitDate(findings[0].commit.time);
      lines.push(`  ${sha.slice(0, 12)}  ${date}`);
      for (const f of findings) {
        const where = f.line > 0 ? `${f.file}:${f.line}` : f.file;
        lines.push(`    ✗ ${where}  [${f.ruleId}] ${f.description}${f.inHead ? "  (still in HEAD)" : ""}`);
      }
      lines.push("");
    }
  } else {
    const scope = result.allowlistedCount > 0 || result.inlineSuppressedCount > 0 ? " within configured scope" : "";
    lines.push(isHistoryIncomplete(result)
      ? "GForge history scan - incomplete, no potential secrets found in scanned content"
      : `GForge history scan - no secrets found${scope}`, "");
  }

  lines.push(
    `Scanned ${plural(result.scannedCount, "file version")} across ${plural(result.commitCount, "commit")} (${result.scope}).`
  );
  if (result.findings.length > 0) lines.push("No secret values are printed above.");

  // Everything that was NOT scanned is said out loud: a clean result must not
  // quietly mean "clean, apart from what was skipped".
  const caveats = [];
  if (result.allowlistedCount > 0) {
    caveats.push(
      `${plural(result.allowlistedCount, "file version")} skipped by .gforgeignore/.gitleaksignore - ` +
        "rerun with --no-allowlist to include them"
    );
  }
  if (result.oversized?.length > 0) {
    const shown = result.oversized
      .slice(0, LIST_LIMIT)
      .map((v) => `${v.path} @ ${v.commit.sha.slice(0, 12)} (${(v.size / 1024 / 1024).toFixed(1)} MB)`);
    const more = result.oversized.length > LIST_LIMIT ? `, and ${result.oversized.length - LIST_LIMIT} more` : "";
    caveats.push(
      `${plural(result.oversized.length, "file version")} over ${HISTORY_MAX_BLOB_BYTES / 1024 / 1024} MB not scanned: ${shown.join(", ")}${more}`
    );
  }
  if (result.unavailableCount > 0) {
    caveats.push(
      `${plural(result.unavailableCount, "file version")} not available locally (for example, in a partial clone) - ` +
        "GForge does not download history to scan it"
    );
  }
  if (result.unreadable?.length > 0) {
    const shown = result.unreadable.slice(0, LIST_LIMIT).map((v) => `${v.path} @ ${v.commit.sha.slice(0, 12)}`);
    const more = result.unreadable.length > LIST_LIMIT ? `, and ${result.unreadable.length - LIST_LIMIT} more` : "";
    caveats.push(`${plural(result.unreadable.length, "file version")} could not be read by Git: ${shown.join(", ")}${more}`);
  }
  if (result.shallow) caveats.push("this is a shallow clone, so history older than its depth was not scanned");
  if (result.customRuleErrors?.length > 0) {
    caveats.push(`${plural(result.customRuleErrors.length, "invalid custom rule")} in ~/.gforge/rules.json ignored`);
  }
  if (caveats.length > 0) {
    lines.push("", "Not scanned:");
    for (const caveat of caveats) lines.push(`  - ${caveat}`);
  }
  if (result.inlineSuppressedCount > 0) {
    lines.push(
      "",
      `Suppressed by inline allow markers: ${plural(result.inlineSuppressedCount, "finding")} - rerun with --no-allowlist to include them.`
    );
  }

  if (isHistoryIncomplete(result) && result.findings.length > 0) {
    lines.push("", "Scan incomplete: the findings above cover only what could be checked.");
  }

  if (result.findings.length > 0) {
    lines.push(
      "",
      "A secret that was ever pushed should be treated as compromised: rotate it first.",
      "Rewriting history removes the copy, not the exposure."
    );
  }

  return `${lines.join("\n")}\n`;
}
