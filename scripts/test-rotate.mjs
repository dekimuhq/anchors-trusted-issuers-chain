#!/usr/bin/env node
// Self-test for scripts/rotate.mjs. Fake `age` and `gh` binaries (node scripts) record every call and
// the stdin each one received, so each case can assert what was, and was NOT, touched. Never uses a
// real seed, the real repo or the real age.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { copyFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { rotate, buildRotated, parseRecipients } from "./rotate.mjs";
import { base64UrlEncode, sha256OfCanonical, sigValid, signerFromSeedB64, publisherKeyOf, fileNameFor } from "./republish.mjs";
import { canonicalize } from "./lib/canonical.mjs";

process.env.ROTATE_TEST = "1";
let n = 0;
const t = async (name, fn) => {
  await fn();
  n++;
  console.log(`ok - ${name}`);
};
const quiet =
  (fn) =>
  async (...a) => {
    const w = process.stdout.write.bind(process.stdout);
    process.stdout.write = () => true;
    try {
      return await fn(...a);
    } finally {
      process.stdout.write = w;
    }
  };
const go = quiet((o) => rotate({ sameDeviceOk: true, ...o }));

function signedHead(version = 4, seed = crypto.randomBytes(32).toString("base64")) {
  const key = signerFromSeedB64(seed);
  const unsigned = {
    kind: "ar.trusted_issuers.v1",
    version,
    issued_at: "2026-11-30T13:52:41.281Z",
    valid_until: "2026-12-30T13:52:41.281Z",
    publisher: "did:web:dekimu.com",
    publisher_key: publisherKeyOf(key),
    previous_sha256: version === 1 ? null : `sha256:${"a".repeat(64)}`,
    issuers: [{ iss: "did:web:dekimu.com:autonomy", added_at: "2026-07-17T00:00:00.000Z", revoked_at: null, families: ["action"], profiles_pinned: null, notes: "x" }],
    sig: null,
  };
  return { ...unsigned, sig: base64UrlEncode(crypto.sign(null, Buffer.from(canonicalize(unsigned)), key)) };
}

const AGE_FAKE = `#!/usr/bin/env node
const fs = require("node:fs");
const a = process.argv.slice(2);
const cfg = JSON.parse(process.env.FAKE_CFG || "{}");
fs.appendFileSync(cfg.calls, "age " + a.join(" ") + "\\n");
if (a[0] === "--version") process.exit(0);
const out = a[a.indexOf("-o") + 1];
if (out === "/dev/null") { fs.readFileSync(0); if (cfg.dryFails) { process.stderr.write("plugin not found"); process.exit(1); } process.exit(0); }
const input = fs.readFileSync(0, "utf8");
fs.writeFileSync(cfg.ageStdin, input);
if (cfg.agePartialThenFail) { fs.writeFileSync(out, "partial"); process.stderr.write("boom"); process.exit(1); }
if (cfg.ageFails) { process.stderr.write("boom"); process.exit(1); }
if (cfg.ageGarbage) { fs.writeFileSync(out, "not an age file"); process.exit(0); }
fs.writeFileSync(out, "age-encryption.org/v1\\n" + "x".repeat(200));
`;
const GH_FAKE = `#!/usr/bin/env node
const fs = require("node:fs");
const a = process.argv.slice(2);
const j = a.join(" ");
const cfg = JSON.parse(process.env.FAKE_CFG || "{}");
fs.appendFileSync(cfg.calls, "gh " + j + "\\n");
const out = (s) => { process.stdout.write(s); process.exit(0); };
if (j.startsWith("auth status")) process.exit(cfg.ghUnauth ? 1 : 0);
if (j.includes("deployment-branch-policies")) out(cfg.branches ?? "main");
if (j.startsWith("api repos/") && j.includes("/environments/signing")) {
  if (cfg.env404) { process.stderr.write("HTTP 404"); process.exit(1); }
  out(JSON.stringify({ deployment_branch_policy: { custom_branch_policies: cfg.customBranches ?? true, protected_branches: false } }));
}
if (j.startsWith("secret set")) {
  fs.writeFileSync(cfg.ghStdin, fs.readFileSync(0, "utf8"));
  if (cfg.setFails) { process.stderr.write("denied"); process.exit(1); }
  fs.writeFileSync(cfg.setMarker, "1");
  process.exit(0);
}
if (j.startsWith("secret list")) {
  const isEnv = j.includes("--env signing");
  const rows = [];
  if (isEnv ? cfg.envHas : cfg.repoHas) rows.push({ name: "SIGNING_KEY_BASE64", updatedAt: "2026-07-17T00:00:00Z" });
  if (isEnv && fs.existsSync(cfg.setMarker) && !cfg.listHides) rows.push({ name: "SIGNING_KEY_BASE64", updatedAt: cfg.staleUpdated ? "2026-07-17T00:00:00Z" : new Date().toISOString() });
  out(JSON.stringify(rows));
}
process.exit(0);
`;

/** A sandbox: chain dir with a signed head, fake age/gh, recipients, escrow + copy dirs. */
function sandbox(cfgIn = {}, { recipients } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "rotate-"));
  const chainDir = path.join(dir, "chain");
  mkdirSync(chainDir);
  const head = signedHead();
  writeFileSync(path.join(chainDir, fileNameFor(head)), JSON.stringify(head, null, 2) + "\n");
  writeFileSync(path.join(chainDir, "head.json"), JSON.stringify(head, null, 2) + "\n");
  const escrowDir = path.join(dir, "escrow");
  const copyTo = path.join(dir, "usb");
  mkdirSync(escrowDir);
  mkdirSync(copyTo);
  const recipientsPath = path.join(dir, "recipients.txt");
  writeFileSync(recipientsPath, recipients ?? "# keys\nage1fido2-hmac1qqqqqqqqqqqqqqqq\nage1hcl3sx67j06jqqqqqqqq\n");
  const cfg = { calls: path.join(dir, "calls.log"), ageStdin: path.join(dir, "age.stdin"), ghStdin: path.join(dir, "gh.stdin"), setMarker: path.join(dir, "set.marker"), ...cfgIn };
  process.env.FAKE_CFG = JSON.stringify(cfg);
  const age = path.join(dir, "age");
  const gh = path.join(dir, "gh");
  writeFileSync(age, AGE_FAKE);
  writeFileSync(gh, GH_FAKE);
  chmodSync(age, 0o755);
  chmodSync(gh, 0o755);
  return { dir, chainDir, head, cfg, escrowPath: path.join(escrowDir, "seed.age"), copyTo, recipientsPath, ageBin: age, ghBin: gh };
}
const callsOf = (s) => (existsSync(s.cfg.calls) ? readFileSync(s.cfg.calls, "utf8") : "");
const chainFiles = (s) => readdirSync(s.chainDir).sort();
const NOW = new Date("2026-12-06T12:00:00.000Z");
const noRemoteWrite = (s) => assert.ok(!callsOf(s).includes("gh secret set"), "must not have touched the secret");

await t("happy path: sealed + copied first, then secret read back, then files renamed into place", async () => {
  const s = sandbox();
  const out = await go({ ...s, now: NOW });
  assert.equal(out.doc.version, 5);
  assert.equal(out.doc.previous_sha256, sha256OfCanonical(s.head));
  assert.notEqual(out.doc.publisher_key, s.head.publisher_key);
  assert.ok(sigValid(out.doc));
  assert.equal(canonicalize(out.doc.issuers), canonicalize(s.head.issuers));
  assert.equal(readFileSync(path.join(s.chainDir, "head.json"), "utf8"), readFileSync(path.join(s.chainDir, out.file), "utf8"));
  assert.ok(!chainFiles(s).some((f) => f.endsWith(".pending")), "no pending files left");
  const log = callsOf(s);
  assert.ok(log.indexOf("age -R") < log.indexOf("gh secret set"), "sealing before the secret");
  assert.ok(log.indexOf("gh secret set") < log.lastIndexOf("gh secret list"));
  assert.ok(existsSync(s.escrowPath) && existsSync(`${s.escrowPath}.pub`));
  assert.ok(existsSync(path.join(s.copyTo, "seed.age")) && existsSync(path.join(s.copyTo, "seed.age.pub")));
  assert.equal(readFileSync(`${s.escrowPath}.pub`, "utf8").trim(), out.doc.publisher_key);
  assert.ok(!/secret delete|\brm\b/.test(log), "nothing is ever deleted");
});

await t("the SAME seed goes to age and to gh, and it is the key the doc is signed with", async () => {
  const s = sandbox();
  const out = await go({ ...s, now: NOW });
  const toAge = readFileSync(s.cfg.ageStdin, "utf8");
  const toGh = readFileSync(s.cfg.ghStdin, "utf8");
  assert.equal(toAge, toGh);
  assert.equal(Buffer.from(toAge, "base64").length, 32);
  assert.equal(publisherKeyOf(signerFromSeedB64(toAge)), out.doc.publisher_key);
});

await t("the seed is never in argv or in any message the script throws", async () => {
  const s = sandbox({ setFails: true });
  let msg = "";
  await go({ ...s, now: NOW }).catch((e) => (msg = e.message));
  const seed = readFileSync(s.cfg.ageStdin, "utf8");
  assert.ok(seed.length > 20 && !callsOf(s).includes(seed) && !msg.includes(seed));
});

await t("age fails -> no secret, no staged files, no escrow", async () => {
  const s = sandbox({ ageFails: true });
  await assert.rejects(go({ ...s, now: NOW }), /sealing failed/);
  noRemoteWrite(s);
  assert.ok(!existsSync(s.escrowPath));
  assert.equal(chainFiles(s).length, 2);
});

await t("age writes a partial file and exits 1 -> the partial is removed", async () => {
  const s = sandbox({ agePartialThenFail: true });
  await assert.rejects(go({ ...s, now: NOW }), /sealing failed/);
  assert.ok(!existsSync(s.escrowPath));
  noRemoteWrite(s);
});

await t("age writes a non-age file -> refused, removed, nothing remote", async () => {
  const s = sandbox({ ageGarbage: true });
  await assert.rejects(go({ ...s, now: NOW }), /not a valid age file/);
  assert.ok(!existsSync(s.escrowPath) && !existsSync(`${s.escrowPath}.pub`));
  noRemoteWrite(s);
});

await t("gh secret set fails -> escrow + copy stay, pending files staged, final files absent", async () => {
  const s = sandbox({ setFails: true });
  await assert.rejects(go({ ...s, now: NOW }), /SAFE in/);
  assert.ok(existsSync(s.escrowPath) && existsSync(path.join(s.copyTo, "seed.age")));
  assert.equal(chainFiles(s).filter((f) => f.endsWith(".pending")).length, 2);
  assert.equal(chainFiles(s).filter((f) => !f.endsWith(".pending")).length, 2);
});

await t("secret not visible after set, or only a stale updatedAt -> refused, final files absent, escrow stays", async () => {
  for (const cfg of [{ listHides: true }, { staleUpdated: true }]) {
    const s = sandbox(cfg);
    await assert.rejects(go({ ...s, now: NOW }), /not confirmed/);
    assert.ok(existsSync(s.escrowPath));
    assert.ok(!chainFiles(s).some((f) => f.includes(".v05.") && !f.endsWith(".pending")));
  }
});

await t("chain dir not writable -> fails at staging, BEFORE the secret is touched", async () => {
  const s = sandbox();
  chmodSync(s.chainDir, 0o500);
  try {
    await assert.rejects(go({ ...s, now: NOW }), /could not stage/);
    noRemoteWrite(s);
  } finally {
    chmodSync(s.chainDir, 0o700);
  }
});

await t("environment problems refuse in preflight with nothing sealed: 404, not main-only, custom policy off", async () => {
  for (const [cfg, re] of [
    [{ env404: true }, /not readable/],
    [{ branches: "main,dev" }, /exactly "main"/],
    [{ customBranches: false }, /not restricted/],
  ]) {
    const s = sandbox(cfg);
    await assert.rejects(go({ ...s, now: NOW }), re);
    assert.ok(!existsSync(s.escrowPath));
    assert.ok(!callsOf(s).includes(`-o ${s.escrowPath}`), "nothing was sealed");
  }
});

await t("gh unauthenticated, age not runnable -> refused in preflight", async () => {
  const s = sandbox({ ghUnauth: true });
  await assert.rejects(go({ ...s, now: NOW }), /not authenticated/);
  const s2 = sandbox();
  await assert.rejects(go({ ...s2, ageBin: path.join(s2.dir, "no-such-age"), now: NOW }), /not runnable/);
});

await t("an existing SIGNING_KEY_BASE64 (environment or repo level) is never overwritten without --force", async () => {
  for (const cfg of [{ envHas: true }, { repoHas: true }]) {
    const s = sandbox(cfg);
    await assert.rejects(go({ ...s, now: NOW }), /already exists/);
    assert.ok(!existsSync(s.escrowPath));
    noRemoteWrite(s);
  }
  const s = sandbox({ repoHas: true });
  const out = await go({ ...s, force: true, now: NOW });
  assert.equal(out.doc.version, 5);
});

await t("existing escrow, sidecar or copy are never overwritten; copy dir must exist", async () => {
  let s = sandbox();
  writeFileSync(s.escrowPath, "precious");
  await assert.rejects(go({ ...s, now: NOW }), /already exists/);
  assert.equal(readFileSync(s.escrowPath, "utf8"), "precious");
  s = sandbox();
  writeFileSync(`${s.escrowPath}.pub`, "x");
  await assert.rejects(go({ ...s, now: NOW }), /already exists/);
  s = sandbox();
  writeFileSync(path.join(s.copyTo, "seed.age"), "precious");
  await assert.rejects(go({ ...s, now: NOW }), /already exists/);
  s = sandbox();
  await assert.rejects(go({ ...s, copyTo: path.join(s.dir, "nope"), now: NOW }), /--copy-to/);
  await assert.rejects(go({ ...s, copyTo: undefined, now: NOW }), /--copy-to/);
});

await t("recipients: one key, a malformed line, comments only, a missing file are refused before anything is sealed", async () => {
  const cases = [
    ["age1fido2-hmac1qqqqqqqqqqqqqqqq\n", /at least 2/],
    ["age1fido2-hmac1qqqqqqqqqqqqqqqq\nREPLACE_ME_WITH_KEY\n", /not a recipient/],
    ["# only comments\n", /at least 2/],
  ];
  for (const [text, re] of cases) {
    const s = sandbox({}, { recipients: text });
    await assert.rejects(go({ ...s, now: NOW }), re);
    assert.ok(!callsOf(s).includes(`-o ${s.escrowPath}`), "nothing was sealed");
  }
  const s = sandbox();
  await assert.rejects(go({ ...s, recipientsPath: path.join(s.dir, "missing.txt"), now: NOW }), /recipients file missing/);
  assert.ok(parseRecipients("age1abcdefghijklmnop\nssh-ed25519 AAAA key\n").ok);
  assert.equal(parseRecipients("age1abcdefghijklmnop\nage1abcdefghijklmnop\n").ok, false, "duplicates count once");
});

await t("a head that does not verify is not carried forward; a clock behind the head is refused", async () => {
  const s = sandbox();
  const bad = { ...s.head, version: 5, issuers: [] };
  writeFileSync(path.join(s.chainDir, fileNameFor(bad)), JSON.stringify(bad));
  await assert.rejects(go({ ...s, now: NOW }), /not validly signed/);
  const s2 = sandbox();
  await assert.rejects(go({ ...s2, now: new Date("2026-01-01T00:00:00Z") }), /clock is behind/);
});

await t("a corrupted second copy is refused before the secret is touched", async () => {
  const s = sandbox();
  const corrupt = (from, to) => {
    copyFileSync(from, to);
    if (!to.endsWith(".pub")) writeFileSync(to, "age-encryption.org/v1\n" + "y".repeat(200)); // looks like age, is not the same bytes
  };
  await assert.rejects(go({ ...s, copyFile: corrupt, now: NOW }), /not an exact copy/);
  noRemoteWrite(s);
});

await t("--check runs the whole preflight and changes nothing", async () => {
  const s = sandbox();
  const out = await go({ ...s, checkOnly: true, now: NOW });
  assert.equal(out.checked, true);
  assert.ok(!callsOf(s).includes(`-o ${s.escrowPath}`) && !callsOf(s).includes("gh secret set"));
  assert.ok(!existsSync(s.escrowPath));
  assert.equal(chainFiles(s).length, 2);
  const bad = sandbox({ envHas: true });
  await assert.rejects(go({ ...bad, checkOnly: true, now: NOW }), /already exists/);
});

await t("preflight runs a dry-run encrypt: a failing age plugin is caught by --check, nothing minted", async () => {
  const s = sandbox({ dryFails: true });
  await assert.rejects(go({ ...s, checkOnly: true, now: NOW }), /dry-run encrypt/);
  assert.ok(!existsSync(s.escrowPath));
});

await t("a second copy on the same disk is refused unless the test hook allows it", async () => {
  const s = sandbox();
  await assert.rejects(rotate({ ...s, now: NOW }), /same disk/);
  noRemoteWrite(s);
});

await t("recipient lines are end-anchored: trailing garbage after an age key is not a recipient", () => {
  assert.equal(parseRecipients("age1abcdefghijklmnop garbage\nage1abcdefghijklmnopq\n").ok, false);
});

await t("the pending-file recovery command is printed BEFORE the secret is set, and in the not-confirmed error", async () => {
  const s = sandbox({ listHides: true });
  const lines = [];
  const w = process.stdout.write.bind(process.stdout);
  process.stdout.write = (c) => (lines.push(String(c)), true);
  let msg = "";
  try {
    await rotate({ ...s, sameDeviceOk: true, now: NOW });
  } catch (e) {
    msg = e.message;
  } finally {
    process.stdout.write = w;
  }
  assert.ok(lines.join("").includes("finish by hand with: mv"));
  assert.match(msg, /finish with: mv/);
});

await t("buildRotated refuses the old key as the new key", () => {
  const seed = crypto.randomBytes(32).toString("base64");
  const head = signedHead(4, seed);
  assert.throws(() => buildRotated({ head, now: NOW, privateKey: signerFromSeedB64(seed) }), /equals the old publisher key/);
  const ok = buildRotated({ head, now: NOW, privateKey: signerFromSeedB64(crypto.randomBytes(32).toString("base64")) });
  assert.equal(ok.version, 5);
});

console.log(`${n} passed`);
