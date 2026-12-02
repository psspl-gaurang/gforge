import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  QUARANTINE_MS,
  UPDATE_LOCK_STALE_MS,
  acquireUpdateLock,
  classifyVersionBump,
  normalizeRegistryUrl,
  packumentUrl,
  describeMajorNotice,
  describeUpdateOutcome,
  parseEngineVersion,
  parseVersion,
  releaseUpdateLock,
  resolveAutoUpdateSettings,
  selectAutoUpdateTarget,
  settingsPath,
  updateCacheIsStale,
  versionAgeMs,
  versionIsNewer
} from "../src/scanner.js";
import { isNewer } from "../src/npm-update.js";
import {
  formatAutoUpdateSettings,
  mergeAutoUpdateSettings,
  runSettingsCommand,
  writeAutoUpdateSettings
} from "../src/settings.js";

const NOW = Date.parse("2026-09-02T00:00:00Z");
const daysAgo = (n) => new Date(NOW - n * 86400000).toISOString();
const hoursAgo = (n) => new Date(NOW - n * 3600000).toISOString();
const ALL_ON = { minor: true, major: true };
const ALL_OFF = { minor: false, major: false };

const pick = (overrides) =>
  selectAutoUpdateTarget({ now: NOW, settings: ALL_ON, versions: [], distTags: {}, time: {}, ...overrides });

test("issue #29: quarantine windows are 48h / 7d / 30d", () => {
  assert.equal(QUARANTINE_MS.patch, 48 * 60 * 60 * 1000);
  assert.equal(QUARANTINE_MS.minor, 7 * 24 * 60 * 60 * 1000);
  assert.equal(QUARANTINE_MS.major, 30 * 24 * 60 * 60 * 1000);
});

test("issue #29: classifies a bump by the literal semver field that moved", () => {
  assert.equal(classifyVersionBump("1.5.2", "1.5.3"), "patch");
  assert.equal(classifyVersionBump("1.5.2", "1.6.0"), "minor");
  assert.equal(classifyVersionBump("1.5.2", "2.0.0"), "major");
  // Pre-1.0 the semantically breaking 0.3.x -> 0.4.0 reads as a minor. That is
  // deliberate and documented; it resolves itself at 1.0.
  assert.equal(classifyVersionBump("0.3.7", "0.3.8"), "patch");
  assert.equal(classifyVersionBump("0.3.7", "0.4.0"), "minor");
  // Not an upgrade, or not a plain release.
  assert.equal(classifyVersionBump("1.5.2", "1.5.2"), null);
  assert.equal(classifyVersionBump("1.5.2", "1.5.1"), null);
  assert.equal(classifyVersionBump("1.5.2", "1.6.0-beta.1"), null);
  assert.equal(classifyVersionBump("1.5.2", "garbage"), null);
});

test("issue #29: a patch waits 48h, and nothing installs before its window elapses", () => {
  const versions = ["1.5.2", "1.5.3"];
  assert.equal(pick({ current: "1.5.2", versions, time: { "1.5.3": hoursAgo(1) } }), null);
  assert.equal(pick({ current: "1.5.2", versions, time: { "1.5.3": hoursAgo(47) } }), null);
  assert.deepEqual(pick({ current: "1.5.2", versions, time: { "1.5.3": hoursAgo(49) } }), {
    version: "1.5.3",
    tier: "patch"
  });
});

test("issue #29: a brand new patch does not stall an older one that has matured", () => {
  // Otherwise a rapid release cadence could keep a machine permanently pinned:
  // every candidate would always be inside its own window.
  const target = pick({
    current: "1.5.1",
    versions: ["1.5.1", "1.5.2", "1.5.3"],
    time: { "1.5.2": daysAgo(10), "1.5.3": hoursAgo(1) }
  });
  assert.deepEqual(target, { version: "1.5.2", tier: "patch" });
});

test("issue #29: minor waits 7 days and honours the user's setting", () => {
  const versions = ["1.5.2", "1.6.0"];
  assert.equal(pick({ current: "1.5.2", versions, time: { "1.6.0": daysAgo(3) } }), null);
  assert.deepEqual(pick({ current: "1.5.2", versions, time: { "1.6.0": daysAgo(10) } }), {
    version: "1.6.0",
    tier: "minor"
  });
  assert.equal(
    pick({ current: "1.5.2", versions, time: { "1.6.0": daysAgo(10) }, settings: ALL_OFF }),
    null
  );
});

test("issue #29: patch installs even when the user disabled auto-update", () => {
  // The one tier that is not disableable - this is where security and critical
  // fixes to GForge itself ship.
  assert.deepEqual(
    pick({ current: "1.5.2", versions: ["1.5.2", "1.5.3"], time: { "1.5.3": daysAgo(3) }, settings: ALL_OFF }),
    { version: "1.5.3", tier: "patch" }
  );
});

test("issue #29: a major only auto-installs when tagged LTS, after 30 days", () => {
  const versions = ["1.5.2", "2.0.0"];

  // No lts tag: never, however old it is. Fail-safe, but it does mean
  // publishing the tag is a release-process obligation.
  assert.equal(pick({ current: "1.5.2", versions, time: { "2.0.0": daysAgo(60) } }), null);

  // Tagged, but still inside the window.
  assert.equal(
    pick({ current: "1.5.2", versions, distTags: { lts: "2.0.0" }, time: { "2.0.0": daysAgo(10) } }),
    null
  );

  // Tagged and matured.
  assert.deepEqual(
    pick({ current: "1.5.2", versions, distTags: { lts: "2.0.0" }, time: { "2.0.0": daysAgo(60) } }),
    { version: "2.0.0", tier: "major" }
  );

  // Disabled by the user.
  assert.equal(
    pick({
      current: "1.5.2",
      versions,
      distTags: { lts: "2.0.0" },
      time: { "2.0.0": daysAgo(60) },
      settings: ALL_OFF
    }),
    null
  );
});

test("issue #29: an eligible LTS major supersedes an eligible patch", () => {
  assert.deepEqual(
    pick({
      current: "1.5.2",
      versions: ["1.5.2", "1.5.3", "2.0.0"],
      distTags: { lts: "2.0.0" },
      time: { "1.5.3": daysAgo(3), "2.0.0": daysAgo(60) }
    }),
    { version: "2.0.0", tier: "major" }
  );
});

test("issue #29: a version with no publish time is never eligible", () => {
  // Quarantine cannot be evaluated without a timestamp, so it fails closed
  // rather than installing something of unknown age.
  assert.equal(pick({ current: "1.5.2", versions: ["1.5.2", "1.5.3"], time: {} }), null);
  assert.equal(versionAgeMs(undefined, NOW), null);
  assert.equal(versionAgeMs("not-a-date", NOW), null);
});

test("issue #29: a clock set behind the registry cannot produce a negative age", () => {
  // Clamped at zero, so skew can only ever make a version look younger (and
  // therefore wait longer) - never old enough to skip its window.
  assert.equal(versionAgeMs(new Date(NOW + 86400000).toISOString(), NOW), 0);
  assert.equal(versionAgeMs(new Date(NOW - 3600000).toISOString(), NOW), 3600000);
});

test("issue #29: GFORGE_AUTO_UPDATE no longer fails open on an unrecognised value", () => {
  // The bug: only 0/false/off/no disabled it, so `disabled`, `never` and `2`
  // all silently kept auto-installing. Anything not clearly affirmative is now
  // treated as off.
  for (const value of ["1", "true", "on", "yes", "YES", "On"]) {
    const resolved = resolveAutoUpdateSettings({ env: { GFORGE_AUTO_UPDATE: value } });
    assert.equal(resolved.minor, true, value);
    assert.equal(resolved.major, true, value);
  }
  for (const value of ["0", "false", "off", "no", "disabled", "never", "2", "garbage"]) {
    const resolved = resolveAutoUpdateSettings({ env: { GFORGE_AUTO_UPDATE: value } });
    assert.equal(resolved.minor, false, value);
    assert.equal(resolved.major, false, value);
  }
});

test("issue #29: settings default to on, and a corrupt file falls back to the default", () => {
  assert.deepEqual(resolveAutoUpdateSettings({}), { minor: true, major: true, source: "default" });
  assert.deepEqual(resolveAutoUpdateSettings({ fileContent: "{not json" }), {
    minor: true,
    major: true,
    source: "default"
  });

  const off = resolveAutoUpdateSettings({ fileContent: JSON.stringify({ autoUpdate: { minor: false, major: false } }) });
  assert.equal(off.minor, false);
  assert.equal(off.major, false);
  assert.equal(off.source, "settings");

  // An env var beats the stored setting, in both directions.
  const envOn = resolveAutoUpdateSettings({
    fileContent: JSON.stringify({ autoUpdate: { minor: false, major: false } }),
    env: { GFORGE_AUTO_UPDATE: "1" }
  });
  assert.equal(envOn.minor, true);
  assert.equal(envOn.source, "env");
});

test("issue #29: a new major always produces a notice, highlighted only when LTS", () => {
  const versions = ["1.5.2", "2.0.0"];

  const lts = describeMajorNotice({ current: "1.5.2", versions, distTags: { lts: "2.0.0" }, settings: ALL_ON });
  assert.equal(lts.highlight, true);
  assert.match(lts.text, /LTS major/);
  // The distinction must survive NO_COLOR / CI / pipes, so it is carried in the
  // wording too, not by colour alone.
  assert.match(lts.text, /^!!/);

  const ltsOff = describeMajorNotice({ current: "1.5.2", versions, distTags: { lts: "2.0.0" }, settings: ALL_OFF });
  assert.equal(ltsOff.highlight, true);
  assert.match(ltsOff.text, /Auto-update is off for majors/);

  const plain = describeMajorNotice({ current: "1.5.2", versions, distTags: {}, settings: ALL_ON });
  assert.equal(plain.highlight, false);
  assert.match(plain.text, /not marked LTS/);
  assert.equal(/^!!/.test(plain.text), false);

  // Nothing to say when there is no newer major.
  assert.equal(describeMajorNotice({ current: "2.0.0", versions, distTags: {}, settings: ALL_ON }), null);
});

test("issue #29: parseVersion accepts only plain releases", () => {
  assert.deepEqual(parseVersion("1.5.2"), [1, 5, 2]);
  assert.deepEqual(parseVersion(" 0.3.7 "), [0, 3, 7]);
  for (const bad of ["1.5", "1.5.2-beta.1", "v1.5.2", "1.5.2+build", "", null, undefined, "latest"]) {
    assert.equal(parseVersion(bad), null, String(bad));
  }
});

test("issue #29: settings live outside state.json so an update cannot wipe them", () => {
  // installManagedHooks rewrites state.json on every update; a preference
  // stored there would be destroyed by the very auto-update it governs.
  const path = settingsPath("/home/example");
  assert.match(path, /\.gforge[/\\]settings\.json$/);
  assert.equal(path.includes("state.json"), false);
});

test("issue #29: writing a setting preserves unrelated keys already on disk", () => {
  const existing = JSON.stringify({ somethingElse: 42, autoUpdate: { minor: false } });
  const merged = mergeAutoUpdateSettings(existing, { major: false });

  assert.equal(merged.somethingElse, 42);
  assert.deepEqual(merged.autoUpdate, { minor: false, major: false });
  // A corrupt file is replaced rather than throwing.
  assert.deepEqual(mergeAutoUpdateSettings("{not json", { minor: false }), { autoUpdate: { minor: false } });
});

test("issue #29: gforge settings --no-autoupdate persists and reports the state", async () => {
  const home = await tempHome();
  const streams = createStreams();

  const result = await runSettingsCommand(["settings", "--no-autoupdate"], streams, { home, env: {} });

  assert.equal(result.exitCode, 0);
  assert.match(streams.out(), /auto-update disabled for minor and major/);
  // The report must say plainly that patch is unaffected, or people will assume
  // the flag covered everything.
  assert.match(streams.out(), /Patch updates still install automatically/);
  assert.match(streams.out(), /auto-update \(minor\)\s+off/);
  assert.match(streams.out(), /auto-update \(patch\)\s+on\s+always/);

  const onDisk = JSON.parse(await readFile(settingsPath(home), "utf8"));
  assert.deepEqual(onDisk.autoUpdate, { minor: false, major: false });
});

test("issue #29: gforge settings warns when the env var overrides the stored value", async () => {
  const home = await tempHome();
  await writeAutoUpdateSettings({ minor: true, major: true }, home);

  const streams = createStreams();
  const result = await runSettingsCommand(["settings"], streams, { home, env: { GFORGE_AUTO_UPDATE: "0" } });

  assert.equal(result.exitCode, 0);
  // Without this the user re-enables auto-update, sees no effect, and has no
  // way to tell why.
  assert.match(streams.out(), /GFORGE_AUTO_UPDATE is set in the environment/);
  assert.match(streams.out(), /source: env/);
});

test("issue #29: contradictory or unknown settings flags fail rather than guessing", async () => {
  const home = await tempHome();

  const both = createStreams();
  assert.equal((await runSettingsCommand(["settings", "--autoupdate", "--no-autoupdate"], both, { home })).exitCode, 1);
  assert.match(both.err(), /cannot be combined/);

  const bogus = createStreams();
  assert.equal((await runSettingsCommand(["settings", "--bogus"], bogus, { home })).exitCode, 1);
  assert.match(bogus.err(), /unknown option/);
});

test("issue #29: the settings report names the tier rules so they are discoverable", () => {
  const output = formatAutoUpdateSettings({ minor: true, major: true, source: "default" }, "/h/.gforge/settings.json");
  assert.match(output, /7-day quarantine/);
  assert.match(output, /30-day quarantine, and only when tagged LTS/);
  assert.match(output, /security and critical fixes ship here/);
});

test("issue #137: an invalid autoUpdate shape never throws and falls back to the defaults", () => {
  for (const autoUpdate of [null, 5, "x", true, []]) {
    const resolved = resolveAutoUpdateSettings({ fileContent: JSON.stringify({ autoUpdate }) });
    assert.deepEqual(resolved, { minor: true, major: true, source: "default", invalid: true }, JSON.stringify(autoUpdate));
  }

  for (const fileContent of ["5", '"x"', "[]", "true"]) {
    const resolved = resolveAutoUpdateSettings({ fileContent });
    assert.equal(resolved.minor, true, fileContent);
    assert.equal(resolved.major, true, fileContent);
    assert.equal(resolved.source, "default", fileContent);
  }
  assert.equal(resolveAutoUpdateSettings({ fileContent: "null" }).minor, true);
});

test("issue #137: only a literal false opts out, and valid opt-outs are kept", () => {
  const invalidMember = resolveAutoUpdateSettings({ fileContent: JSON.stringify({ autoUpdate: { minor: "false", major: null } }) });
  assert.equal(invalidMember.minor, true);
  assert.equal(invalidMember.major, true);
  assert.equal(invalidMember.invalid, true);

  const minorOff = resolveAutoUpdateSettings({ fileContent: JSON.stringify({ autoUpdate: { minor: false } }) });
  assert.deepEqual(minorOff, { minor: false, major: true, source: "settings" });

  const mixed = resolveAutoUpdateSettings({ fileContent: JSON.stringify({ autoUpdate: { minor: false, major: 0 } }) });
  assert.equal(mixed.minor, false);
  assert.equal(mixed.major, true);
});

test("issue #137: merging repairs an invalid autoUpdate and keeps other keys", () => {
  for (const autoUpdate of [null, "abc", [1, 2], 7]) {
    const merged = mergeAutoUpdateSettings(JSON.stringify({ keep: 1, autoUpdate }), { minor: false });
    assert.deepEqual(merged, { keep: 1, autoUpdate: { minor: false } }, JSON.stringify(autoUpdate));
  }
  assert.deepEqual(mergeAutoUpdateSettings("[1,2]", { major: false }), { autoUpdate: { major: false } });
});

test("issue #137: gforge settings reports and repairs a null autoUpdate without failing", async () => {
  const home = await tempHome();
  await writeAutoUpdateSettings({ minor: true, major: true }, home);
  await writeFile(settingsPath(home), '{"autoUpdate":null}\n');

  const inspect = createStreams();
  const result = await runSettingsCommand(["settings"], inspect, { home, env: {} });
  assert.equal(result.exitCode, 0);
  assert.equal(inspect.err(), "");
  assert.match(inspect.out(), /auto-update \(minor\)\s+on/);
  assert.match(inspect.out(), /Warning: the stored autoUpdate setting is invalid/);

  const repair = createStreams();
  assert.equal((await runSettingsCommand(["settings", "--no-autoupdate"], repair, { home, env: {} })).exitCode, 0);
  assert.equal(repair.err(), "");
  assert.doesNotMatch(repair.out(), /Warning: the stored autoUpdate/);
  const onDisk = JSON.parse(await readFile(settingsPath(home), "utf8"));
  assert.deepEqual(onDisk.autoUpdate, { minor: false, major: false });
});

function createStreams() {
  let out = "";
  let err = "";
  return {
    stdout: { write: (s) => { out += s; } },
    stderr: { write: (s) => { err += s; } },
    out: () => out,
    err: () => err
  };
}

// ---------------------------------------------------------------------------
// issue #84: concurrency control for the background update worker
// ---------------------------------------------------------------------------

test("issue #84: only one worker can hold the update lock at a time", async () => {
  // The reported bug: two commits in quick succession both saw the cache as
  // stale and each spawned a worker, so two `npm install -g` ran against the
  // same global package directory. Reproduced at 2/2 before this lock.
  const path = await lockPath();
  const now = 1_000_000_000_000;

  assert.equal(acquireUpdateLock({ path, now }), true);
  assert.equal(acquireUpdateLock({ path, now: now + 1000 }), false);
  assert.equal(acquireUpdateLock({ path, now: now + UPDATE_LOCK_STALE_MS - 1 }), false);
});

test("issue #84: a crashed worker's lock goes stale rather than blocking forever", async () => {
  const path = await lockPath();
  const now = 1_000_000_000_000;

  assert.equal(acquireUpdateLock({ path, now }), true);
  // A worker that dies without releasing must not disable updates permanently.
  assert.equal(acquireUpdateLock({ path, now: now + UPDATE_LOCK_STALE_MS + 1 }), true);
});

test("issue #84: an unreadable or malformed lock is treated as abandoned", async () => {
  const now = 1_000_000_000_000;

  const corrupt = await lockPath();
  await writeFile(corrupt, "{not json");
  assert.equal(acquireUpdateLock({ path: corrupt, now }), true);

  const noTimestamp = await lockPath();
  await writeFile(noTimestamp, JSON.stringify({ pid: 1 }));
  assert.equal(acquireUpdateLock({ path: noTimestamp, now }), true);
});

test("issue #84: releasing frees the lock, and releasing twice is harmless", async () => {
  const path = await lockPath();
  const now = 1_000_000_000_000;

  assert.equal(acquireUpdateLock({ path, now }), true);
  releaseUpdateLock(path);
  assert.equal(acquireUpdateLock({ path, now }), true);

  releaseUpdateLock(path);
  assert.doesNotThrow(() => releaseUpdateLock(path));
});

test("issue #84: stealing a stale lock does not carry off a live one", async () => {
  // The subtle half. Renaming alone is not a sufficient arbiter: once one
  // process has stolen the stale lock and claimed a fresh one, a second
  // stealer's rename would pick up *that live lock* instead of the dead one,
  // and both would install. A stress run caught this at 1-in-3.
  const path = await lockPath();
  const stale = 1_000_000_000_000;
  const now = stale + UPDATE_LOCK_STALE_MS + 1;

  await writeFile(path, JSON.stringify({ pid: 99999, startedAt: stale }));

  // First stealer wins and now holds a fresh lock.
  assert.equal(acquireUpdateLock({ path, now }), true);
  const held = JSON.parse(await readFile(path, "utf8"));
  assert.equal(held.pid, process.pid);

  // A second stealer that judged the *old* lock stale must not take this one.
  assert.equal(acquireUpdateLock({ path, now }), false);
  // ...and must leave the live lock in place rather than destroying it.
  const after = JSON.parse(await readFile(path, "utf8"));
  assert.deepEqual(after, held);
});

test("issue #84: the lock leaves no stray takeover files behind", async () => {
  const path = await lockPath();
  const stale = 1_000_000_000_000;

  await writeFile(path, JSON.stringify({ pid: 99999, startedAt: stale }));
  assert.equal(acquireUpdateLock({ path, now: stale + UPDATE_LOCK_STALE_MS + 1 }), true);
  releaseUpdateLock(path);

  const { readdir } = await import("node:fs/promises");
  const leftover = (await readdir(dirname(path))).filter((name) => name.includes("stale"));
  assert.deepEqual(leftover, []);
});

test("issue #84: a worker rechecks the cache after locking, so a late arrival is a no-op", async () => {
  // Mutual exclusion alone is not enough. A worker that starts late can acquire
  // the lock cleanly after the winner has finished and released it, and would
  // then repeat the install - it still carries the old baked-in version and
  // cannot otherwise tell the work is done. The freshly written cache is the
  // signal. This predicate is what the worker consults once it holds the lock.
  const now = 1_000_000_000_000;
  const path = await lockPath();

  // A check that just happened: nothing to do.
  await writeFile(path, JSON.stringify({ checkedAt: now - 1000 }));
  assert.equal(updateCacheIsStale(now, path), false);

  // A day later it is due again, so the lock never over-blocks.
  assert.equal(updateCacheIsStale(now + 25 * 60 * 60 * 1000, path), true);

  // No cache, or an unreadable one, means a check is due.
  const missing = await lockPath();
  assert.equal(updateCacheIsStale(now, missing), true);
  await writeFile(missing, "{not json");
  assert.equal(updateCacheIsStale(now, missing), true);
});

// Every temp directory these tests create is registered for removal: a suite
// that litters tmpdir is its own small maintenance problem (issue #55).
const tempDirs = [];
test.after(async () => {
  await Promise.all(tempDirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function tempHome() {
  const dir = await mkdtemp(join(tmpdir(), "gforge-settings-"));
  tempDirs.push(dir);
  return dir;
}

let lockSeq = 0;
async function lockPath() {
  const dir = await mkdtemp(join(tmpdir(), "gforge-lock-"));
  tempDirs.push(dir);
  return join(dir, `update-${(lockSeq += 1)}.lock`);
}

// ---------------------------------------------------------------------------
// issue #79: the quarantine check and the install must agree on the registry
// ---------------------------------------------------------------------------

test("issue #79: only http(s) registries are accepted", () => {
  // The value reaches a fetch(), so a non-http(s) scheme is refused rather than
  // passed along. Scheme is only half of it - the content is pinned separately
  // below, because a plain https: URL can still carry a command separator.
  assert.equal(normalizeRegistryUrl("https://registry.npmjs.org/"), "https://registry.npmjs.org/");
  assert.equal(normalizeRegistryUrl("http://mirror.corp:4873/"), "http://mirror.corp:4873/");
  // Trailing slash is normalised, so the packument path cannot end up doubled
  // or missing a separator.
  assert.equal(normalizeRegistryUrl("https://registry.npmjs.org"), "https://registry.npmjs.org/");
  assert.equal(normalizeRegistryUrl("  https://a.example/  "), "https://a.example/");

  for (const bad of ["file:///etc/passwd", "javascript:alert(1)", "not a url", "", "   ", null, undefined]) {
    assert.equal(normalizeRegistryUrl(bad), null, JSON.stringify(bad));
  }
});

test("PR #77 review: an accepted registry cannot carry shell metacharacters", () => {
  // On Windows npm is npm.cmd and can only be spawned through a shell, and
  // `shell: true` concatenates argv without escaping it. The scheme check let
  // this through: `npm config get registry` returns the value from .npmrc
  // verbatim, the URL parser does not encode `&`, `|`, `;`, `$` or `(`, and `&`
  // separates commands - so `https://registry.npmjs.org/&ver&` reached the
  // spawn and ran `ver` as its own process.
  //
  // The structural fix is that the registry is passed through npm_config_registry
  // instead of a --registry= argument, so it never reaches argv. This pins the
  // second lock: a value that survives normalisation is safe to concatenate.
  assert.equal(normalizeRegistryUrl("https://registry.npmjs.org/&ver&"), null);

  for (const bad of [
    "https://evil.com/a&calc",
    "https://evil.com/a|whoami",
    "https://evil.com/a;id",
    "https://evil.com/a$(id)",
    "https://evil.com/a`id`",     // percent-encoded by the parser, still refused
    "https://evil.com/a>out",
    "https://evil.com/a<in",
    "https://evil.com/%USERPROFILE%",
    "https://evil.com/a^b",
    "https://evil.com/a!b",
    'https://evil.com/a"b',
    "https://evil.com/a'b"
  ]) {
    assert.equal(normalizeRegistryUrl(bad), null, JSON.stringify(bad));
  }

  // The invariant the spawn depends on, stated as a property rather than a
  // list: nothing that survives normalisation carries shell syntax.
  const unsafe = /[\s&|;<>()$`\\"'!^%]/;
  for (const value of [
    "https://registry.npmjs.org/",
    "http://mirror.corp:4873/",
    "https://npm.pkg.github.com/",
    "https://artifactory.corp/api/npm/npm-virtual/"
  ]) {
    const normalised = normalizeRegistryUrl(value);
    assert.ok(normalised, `${value} is a legitimate registry and must still be accepted`);
    assert.equal(unsafe.test(normalised), false, normalised);
  }
});

test("issue #79: the packument is fetched from the configured registry, not a hardcoded one", () => {
  // The mismatch this closes: metadata read from the public registry while the
  // install resolved a corporate mirror, so the artifact installed was never
  // the one whose age quarantine had approved.
  assert.equal(packumentUrl("http://mirror.corp:4873/"), "http://mirror.corp:4873/gforge");
  assert.equal(packumentUrl("https://registry.npmjs.org"), "https://registry.npmjs.org/gforge");
  // An unusable or absent value falls back to the public registry rather than
  // producing a malformed URL.
  assert.equal(packumentUrl(null), "https://registry.npmjs.org/gforge");
  assert.equal(packumentUrl("file:///etc/passwd"), "https://registry.npmjs.org/gforge");
});

// ---------------------------------------------------------------------------
// issue #83: a zero exit from npm is not proof the update took effect
// ---------------------------------------------------------------------------

test("issue #83: an install only counts when the engine on disk is the new version", () => {
  // `npm install -g` can exit 0 and never run the package's postinstall -
  // ignore-scripts in .npmrc or npm_config_ignore_scripts, or a postinstall
  // that fails without npm propagating it. Refreshing ~/.gforge/hooks is
  // exactly what that step does, so the engine the next commit runs would stay
  // on the old version while the log and cache both claimed success.
  assert.deepEqual(describeUpdateOutcome({ code: 0, onDisk: "0.3.5", version: "0.3.5" }), {
    refreshed: true,
    outcome: "installed"
  });

  // Package installed, hooks untouched: the reported failure mode.
  assert.deepEqual(describeUpdateOutcome({ code: 0, onDisk: "0.3.0", version: "0.3.5" }), {
    refreshed: false,
    outcome: "installed-but-hooks-stale(onDisk=0.3.0)"
  });

  // Engine unreadable - cannot prove it refreshed, so do not claim it did.
  assert.deepEqual(describeUpdateOutcome({ code: 0, onDisk: null, version: "0.3.5" }), {
    refreshed: false,
    outcome: "installed-but-hooks-stale(onDisk=unknown)"
  });

  // A genuine npm failure keeps reporting as a failure, not as staleness.
  assert.equal(describeUpdateOutcome({ code: 1, onDisk: null, version: "0.3.5" }).outcome, "failed(exit=1)");
  assert.equal(describeUpdateOutcome({ code: -1, onDisk: null, version: "0.3.5" }).outcome, "failed(exit=-1)");
});

test("issue #83: the engine's baked version is read from the installed file", () => {
  // getScannerContent() substitutes the placeholder at install time, so an
  // installed copy carries a literal version.
  assert.equal(parseEngineVersion('const RUNNING_VERSION = "0.3.9";'), "0.3.9");
  assert.equal(parseEngineVersion('// header\nconst RUNNING_VERSION = "1.0.0";\nmore()'), "1.0.0");

  // An un-substituted placeholder means a source checkout, not an install, and
  // must not be mistaken for a real version.
  assert.equal(parseEngineVersion('const RUNNING_VERSION = "__GFORGE_VERSION__";'), null);

  for (const bad of ["", null, undefined, "nothing here", "const RUNNING_VERSION = 0.3.9;"]) {
    assert.equal(parseEngineVersion(bad), null, JSON.stringify(bad));
  }
});

test("issue #49: the engine's version comparison agrees with the CLI's on every pair", () => {
  // Two implementations exist because the engine is copied standalone into
  // ~/.gforge/hooks and cannot import npm-update.js. They must not drift: the
  // CLI's copy decides what `gforge update` reports, and the engine's copy both
  // gates the commit-time notice and orders the candidates the unattended
  // installer picks from.
  const edgeCases = [
    ["0.3.10", "0.3.9"], // numeric, not lexical
    ["0.10.0", "0.9.9"],
    ["1.0.0", "0.99.99"],
    ["1.0", "1.0.0"], // missing component reads as 0
    ["1.0.0", "1.0"],
    ["1.2.3", "1.2.3"],
    ["1.2.3-beta.1", "1.2.3"], // prerelease tail is dropped by parseInt
    ["1.2.3", "1.2.3-beta.1"],
    ["v1.2.3", "1.2.3"], // unparseable components read as 0
    ["", "0.0.1"],
    ["0.0.1", ""],
    ["abc", "def"]
  ];

  const corpus = [];
  for (let major = 0; major <= 2; major += 1) {
    for (let minor = 0; minor <= 11; minor += 1) {
      for (let patch = 0; patch <= 11; patch += 1) corpus.push(`${major}.${minor}.${patch}`);
    }
  }
  const pairs = [...edgeCases];
  for (const a of corpus) for (const b of corpus) pairs.push([a, b]);

  const disagreements = pairs.filter(([a, b]) => versionIsNewer(a, b) !== isNewer(a, b));
  assert.deepEqual(disagreements, []);
  assert.ok(pairs.length > 100000, `the corpus must actually be exercised, got ${pairs.length}`);

  // And the answers themselves are the right ones, not merely identical.
  assert.equal(versionIsNewer("0.3.10", "0.3.9"), true);
  assert.equal(versionIsNewer("1.2.3", "1.2.3"), false);
  assert.equal(versionIsNewer("0.3.9", "0.3.10"), false);
});
