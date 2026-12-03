#!/usr/bin/env node
// Self-test for the sealed seed export (lib/seal.mjs, seal-seed.mjs, seal-open.mjs).
// Uses a throwaway seed; never touches SIGNING_KEY_BASE64.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { seal, open, keygen, ed25519PublicKey, b64u } from "./lib/seal.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
let n = 0;
const t = (name, fn) => {
  fn();
  n++;
  console.log(`ok - ${name}`);
};

const seed = crypto.randomBytes(32);
const r = keygen();

t("round trip returns the same seed", () => {
  assert.deepEqual(open(seal(seed, r.pub), r.priv), seed);
});

t("pub is the seed's ed25519 public key", () => {
  assert.equal(seal(seed, r.pub).pub, ed25519PublicKey(seed));
  assert.match(ed25519PublicKey(seed), /^ed25519:[A-Za-z0-9_-]{43}$/);
});

t("a different recipient key cannot open it", () => {
  assert.throws(() => open(seal(seed, r.pub), keygen().priv));
});

t("tampered ciphertext is refused", () => {
  const s = seal(seed, r.pub);
  const ct = Buffer.from(s.ct, "base64url");
  ct[0] ^= 1;
  assert.throws(() => open({ ...s, ct: b64u(ct) }, r.priv));
});

t("a swapped pub (aad) is refused", () => {
  const s = seal(seed, r.pub);
  assert.throws(() => open({ ...s, pub: ed25519PublicKey(crypto.randomBytes(32)) }, r.priv));
});

t("unknown format is refused", () => {
  assert.throws(() => open({ ...seal(seed, r.pub), v: 2 }, r.priv), /unknown sealed format/);
});

// End to end through the two CLIs, with a temp head.json.
const dir = mkdtempSync(path.join(tmpdir(), "seal-test-"));
const seedB64 = seed.toString("base64");
const runSeal = (headPub, recipient) => {
  const head = path.join(dir, `head-${n}.json`);
  writeFileSync(head, JSON.stringify({ publisher_key: headPub }));
  return spawnSync(process.execPath, [path.join(here, "seal-seed.mjs")], {
    env: { ...process.env, SIGNING_KEY_BASE64: seedB64, RECIPIENT: recipient, OUT: path.join(dir, "sealed.json"), HEAD_FILE: head },
    encoding: "utf8",
  });
};

t("seal-seed refuses a seed that is not head.json publisher_key, without printing it", () => {
  const res = runSeal(ed25519PublicKey(crypto.randomBytes(32)), b64u(r.pub));
  assert.equal(res.status, 1);
  assert.ok(!(res.stdout + res.stderr).includes(seedB64));
});

t("seal-seed refuses a malformed recipient", () => {
  const res = runSeal(ed25519PublicKey(seed), "not-a-key");
  assert.equal(res.status, 1);
  assert.match(res.stderr, /RECIPIENT/);
});

t("seal-seed → seal-open round trip; the seed is never printed by seal-seed", () => {
  const keyFile = path.join(dir, "seal.key");
  const kg = spawnSync(process.execPath, [path.join(here, "seal-open.mjs"), "keygen", keyFile], { encoding: "utf8" });
  assert.equal(kg.status, 0, kg.stderr);
  const head = path.join(dir, "head-ok.json");
  writeFileSync(head, JSON.stringify({ publisher_key: ed25519PublicKey(seed) }));
  const s = spawnSync(process.execPath, [path.join(here, "seal-seed.mjs")], {
    env: { ...process.env, SIGNING_KEY_BASE64: seedB64, RECIPIENT: kg.stdout.trim(), OUT: path.join(dir, "sealed.json"), HEAD_FILE: head },
    encoding: "utf8",
  });
  assert.equal(s.status, 0, s.stderr);
  assert.ok(!(s.stdout + s.stderr).includes(seedB64));
  assert.ok(!readFileSync(path.join(dir, "sealed.json"), "utf8").includes(seedB64));
  const o = spawnSync(process.execPath, [path.join(here, "seal-open.mjs"), "open", keyFile, path.join(dir, "sealed.json")], {
    env: { ...process.env, HEAD_FILE: head },
    encoding: "utf8",
  });
  assert.equal(o.status, 0, o.stderr);
  assert.equal(o.stdout, seedB64);
  assert.match(o.stderr, /matches head\.json publisher_key/);
});

t("keygen refuses to overwrite an existing key file", () => {
  const keyFile = path.join(dir, "seal.key");
  const again = spawnSync(process.execPath, [path.join(here, "seal-open.mjs"), "keygen", keyFile], { encoding: "utf8" });
  assert.equal(again.status, 1);
});

console.log(`seal-seed self-test: ${n} passed`);
