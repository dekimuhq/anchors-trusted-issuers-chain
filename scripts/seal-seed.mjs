#!/usr/bin/env node
// One-shot sealed export of SIGNING_KEY_BASE64 (run by export-seed-sealed.yml).
//
// GitHub holds the only copy of the publisher seed (genesis was no-escrow). This seals
// it to a one-time X25519 recipient the founder generated locally with
// `node scripts/seal-open.mjs keygen`, and writes ciphertext only. It refuses unless the
// seed's public key equals head.json `publisher_key`, so the right key is exported.
// Never prints, logs or writes the seed. Audit 2026-12-03 C-15 / founder step F3.
//
// env: SIGNING_KEY_BASE64 (base64 raw 32-byte seed) · RECIPIENT (base64url X25519 public key)
//      OUT (default sealed-seed.json) · HEAD_FILE (default chain/head.json; tests only)
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { seal, fromB64u, ed25519PublicKey } from "./lib/seal.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fail = (msg) => {
  console.error(`::error::${msg}`);
  process.exit(1);
};

const b64 = (process.env.SIGNING_KEY_BASE64 ?? "").trim();
if (!b64) fail("SIGNING_KEY_BASE64 is empty");
const seed = Buffer.from(b64, "base64");
if (seed.length !== 32) fail(`SIGNING_KEY_BASE64 decodes to ${seed.length} bytes; expected 32`);

let recipient;
try {
  recipient = fromB64u((process.env.RECIPIENT ?? "").trim(), 32, "RECIPIENT");
} catch (e) {
  fail(e.message);
}

const head = JSON.parse(readFileSync(process.env.HEAD_FILE ?? path.join(here, "..", "chain", "head.json"), "utf8"));
const pub = ed25519PublicKey(seed);
if (pub !== head.publisher_key) fail(`seed public key ${pub} is not head.json publisher_key ${head.publisher_key}`);

let sealed;
try {
  sealed = seal(seed, recipient);
} catch (e) {
  seed.fill(0);
  fail(e.message);
}
seed.fill(0);
writeFileSync(process.env.OUT ?? "sealed-seed.json", JSON.stringify(sealed, null, 2) + "\n", { mode: 0o600 });
console.log(`sealed the seed for ${pub} to recipient ${(process.env.RECIPIENT ?? "").trim()}`);
