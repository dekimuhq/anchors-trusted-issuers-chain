#!/usr/bin/env node
// Self-test for scripts/rotate.mjs. Fake `age` and `gh` binaries record every call, so each case
// can assert what was (and was NOT) touched. Never uses a real seed or the real repo.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { rotate, buildRotated } from "./rotate.mjs";
import { base64UrlEncode, sha256OfCanonical, sigValid, signerFromSeedB64, publisherKeyOf, fileNameFor } from "./republish.mjs";
import { canonicalize } from "./lib/canonical.mjs";

let n = 0;
const t = async (name, fn) => {
  await fn();
  n++;
  console.log(`ok - ${name}`);
};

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

/** A sandbox: chain dir with a signed head, fake age/gh, recipients file, escrow dir. */
function sandbox({ ghEnvPolicy = "main", ageFails = false, ageWritesGarbage = false, ghSetFails = false, ghListHides = false } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "rotate-"));
  const chainDir = path.join(dir, "chain");
  mkdirSync(chainDir);
  const head = signedHead();
  writeFileSync(path.join(chainDir, fileNameFor(head)), JSON.stringify(head, null, 2) + "\n");
  writeFileSync(path.join(chainDir, "head.json"), JSON.stringify(head, null, 2) + "\n");
  const calls = path.join(dir, "calls.log");
  const escrowDir = path.join(dir, "escrow");
  mkdirSync(escrowDir);
  const recipientsPath = path.join(dir, "recipients.txt");
  writeFileSync(recipientsPath, "# keys\nage1fakefakefake\n");
  const age = path.join(dir, "age");
  writeFileSync(
    age,
    `#!/bin/sh
echo "age $*" >> "${calls}"
[ "$1" = "--version" ] && exit 0
${ageFails ? 'echo "boom" >&2; exit 1' : ""}
out=""; while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
cat > /dev/null
${ageWritesGarbage ? 'echo "not an age file" > "$out"' : `{ echo "age-encryption.org/v1"; head -c 200 /dev/zero | tr '\\0' 'x'; } > "$out"`}
`,
  );
  const gh = path.join(dir, "gh");
  writeFileSync(
    gh,
    `#!/bin/sh
echo "gh $*" >> "${calls}"
case "$1 $2" in
  "auth status") exit 0;;
esac
case "$*" in
  *"deployment-branch-policies"*) echo "${ghEnvPolicy}"; exit 0;;
  "api repos/"*"/environments/signing") echo '{"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false}}'; exit 0;;
  "secret set"*) cat > /dev/null; ${ghSetFails ? "exit 1" : "exit 0"};;
  "secret list"*) ${ghListHides ? "exit 0" : 'echo "SIGNING_KEY_BASE64"; exit 0'};;
esac
exit 0
`,
  );
  chmodSync(age, 0o755);
  chmodSync(gh, 0o755);
  return { dir, chainDir, head, calls, escrowPath: path.join(escrowDir, "seed.age"), recipientsPath, ageBin: age, ghBin: gh };
}
const callsOf = (s) => (existsSync(s.calls) ? readFileSync(s.calls, "utf8") : "");
const chainFiles = (s) => readdirSync(s.chainDir).sort();
const NOW = new Date("2026-12-06T12:00:00.000Z");

await t("happy path: sealed first, then env secret, then chain files; doc links to the old head and verifies", async () => {
  const s = sandbox();
  const out = await rotate({ ...s, now: NOW });
  assert.equal(out.doc.version, 5);
  assert.equal(out.doc.previous_sha256, sha256OfCanonical(s.head));
  assert.notEqual(out.doc.publisher_key, s.head.publisher_key);
  assert.ok(sigValid(out.doc));
  assert.equal(canonicalize(out.doc.issuers), canonicalize(s.head.issuers));
  assert.equal(readFileSync(path.join(s.chainDir, "head.json"), "utf8"), readFileSync(path.join(s.chainDir, out.file), "utf8"));
  const log = callsOf(s);
  assert.ok(log.indexOf("age -R") < log.indexOf("gh secret set"), "sealing must come before the env secret");
  assert.ok(log.indexOf("gh secret set") < log.indexOf("gh secret list"));
  assert.ok(existsSync(s.escrowPath));
  assert.ok(!/secret delete|rm /.test(log), "nothing is ever deleted");
});

await t("the seed is never in any argument or output of the calls", async () => {
  const s = sandbox();
  await rotate({ ...s, now: NOW });
  // the seed is only ever stdin; args contain only paths, names and flags
  assert.ok(!/[A-Za-z0-9+/]{43}=/.test(callsOf(s)));
});

await t("age fails -> no env secret, no chain file, no escrow file", async () => {
  const s = sandbox({ ageFails: true });
  await assert.rejects(rotate({ ...s, now: NOW }), /sealing failed/);
  assert.ok(!callsOf(s).includes("gh secret set"));
  assert.ok(!existsSync(s.escrowPath));
  assert.deepEqual(chainFiles(s).length, 2);
});

await t("age writes a non-age file -> refused before anything remote, partial escrow removed", async () => {
  const s = sandbox({ ageWritesGarbage: true });
  await assert.rejects(rotate({ ...s, now: NOW }), /not a valid age file/);
  assert.ok(!callsOf(s).includes("gh secret set"));
  assert.ok(!existsSync(s.escrowPath));
});

await t("gh secret set fails -> escrow stays (the recovery copy), no chain file, error says the seed is safe", async () => {
  const s = sandbox({ ghSetFails: true });
  await assert.rejects(rotate({ ...s, now: NOW }), /seed is SAFE/);
  assert.ok(existsSync(s.escrowPath));
  assert.equal(chainFiles(s).length, 2);
});

await t("secret not visible after set -> no chain file, escrow stays", async () => {
  const s = sandbox({ ghListHides: true });
  await assert.rejects(rotate({ ...s, now: NOW }), /not visible/);
  assert.ok(existsSync(s.escrowPath));
  assert.equal(chainFiles(s).length, 2);
});

await t("environment not main-only -> refused in preflight, nothing written or sealed", async () => {
  const s = sandbox({ ghEnvPolicy: "main,dev" });
  await assert.rejects(rotate({ ...s, now: NOW }), /expected exactly "main"/);
  assert.ok(!existsSync(s.escrowPath));
  assert.ok(!callsOf(s).includes("age -R"));
});

await t("an existing escrow file is never overwritten", async () => {
  const s = sandbox();
  writeFileSync(s.escrowPath, "precious");
  await assert.rejects(rotate({ ...s, now: NOW }), /already exists/);
  assert.equal(readFileSync(s.escrowPath, "utf8"), "precious");
});

await t("a head that does not verify is not carried forward", async () => {
  const s = sandbox();
  const bad = { ...s.head, issuers: [] };
  writeFileSync(path.join(s.chainDir, fileNameFor(bad)), JSON.stringify(bad));
  await assert.rejects(rotate({ ...s, now: NOW }), /not validly signed/);
});

await t("buildRotated refuses the old key as the new key", () => {
  const seed = crypto.randomBytes(32).toString("base64");
  const head = signedHead(4, seed);
  assert.throws(() => buildRotated({ head, now: NOW, privateKey: signerFromSeedB64(seed) }), /equals the old publisher key/);
  const ok = buildRotated({ head, now: NOW, privateKey: signerFromSeedB64(crypto.randomBytes(32).toString("base64")) });
  assert.equal(ok.version, 5);
});

console.log(`${n} passed`);
