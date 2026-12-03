#!/usr/bin/env node
// Founder side of the sealed seed export (pairs with seal-seed.mjs). Run it locally from a
// clone of this repo checked out at the merge commit (so lib/ and chain/head.json are there),
// with every file in RAM (/dev/shm). Never on a runner.
//
//   node scripts/seal-open.mjs keygen /dev/shm/seal.key
//       → writes a one-time X25519 private key (0600) and prints its public recipient
//   node scripts/seal-open.mjs open /dev/shm/seal.key sealed-seed.json /dev/shm/chain-seed.b64
//       → writes the base64 seed to the output file only (0600, never overwrites); nothing
//         secret goes to stdout or stderr
//
// `open` refuses unless the opened seed's public key equals chain/head.json publisher_key
// (HEAD_FILE overrides the path; if set it must exist) or, with no head.json, the pinned
// bootstrap key below. Anyone can seal to a recipient (it is a public dispatch input), so
// this check is what proves the blob is the real seed. Review F1/F2/F5, chain#18.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { keygen, open, b64u, fromB64u, recipientOf } from "./lib/seal.mjs";

// BOOTSTRAP_PUBLISHER_KEY pinned in @dekimuhq/trusted-issuers since 1.0.0 (genesis 2026-07-17).
const PINNED_PUBLISHER_KEY = "ed25519:1xTV4r0WgqzcrRy-A-JPJBdQPleWUReSxfRO9x9Yifk";

const [cmd, keyFile, sealedFile, outFile] = process.argv.slice(2);
const die = (msg) => {
  console.error(`seal-open: ${msg}`);
  process.exit(1);
};
const usage = "usage: seal-open.mjs keygen <keyfile> | open <keyfile> <sealed.json> <outfile>";
if (!keyFile) die(usage);
const inRam = (f) => path.resolve(f).startsWith("/dev/shm/");

if (cmd === "keygen") {
  if (!inRam(keyFile)) console.error("seal-open: warning: key file is not under /dev/shm (RAM)");
  if (existsSync(keyFile)) die(`${keyFile} exists; refusing to overwrite a key`);
  const { priv, pub } = keygen();
  if (!recipientOf(priv).equals(pub)) die("keygen self-check failed");
  writeFileSync(keyFile, b64u(priv) + "\n", { mode: 0o600, flag: "wx" });
  console.log(b64u(pub));
} else if (cmd === "open") {
  if (!sealedFile || !outFile) die(usage);
  if (!inRam(outFile)) console.error("seal-open: warning: output file is not under /dev/shm (RAM)");

  let expected;
  let source;
  if (process.env.HEAD_FILE !== undefined) {
    if (!existsSync(process.env.HEAD_FILE)) die(`HEAD_FILE ${process.env.HEAD_FILE} does not exist`);
    expected = JSON.parse(readFileSync(process.env.HEAD_FILE, "utf8")).publisher_key;
    source = process.env.HEAD_FILE;
  } else {
    const headFile = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "chain", "head.json");
    if (existsSync(headFile)) {
      expected = JSON.parse(readFileSync(headFile, "utf8")).publisher_key;
      source = "chain/head.json";
    } else {
      expected = PINNED_PUBLISHER_KEY;
      source = "the pinned bootstrap key";
    }
  }

  const priv = fromB64u(readFileSync(keyFile, "utf8").trim(), 32, "key file");
  const sealed = JSON.parse(readFileSync(sealedFile, "utf8"));
  const seed = open(sealed, priv);
  if (sealed.pub !== expected) {
    seed.fill(0);
    die(`opened a seed for ${sealed.pub}, but ${source} says ${expected}: NOT the publisher seed, nothing written`);
  }
  writeFileSync(outFile, seed.toString("base64"), { mode: 0o600, flag: "wx" });
  seed.fill(0);
  console.error(`seal-open: wrote the seed for ${sealed.pub} to ${outFile} (matches ${source})`);
} else {
  die(`unknown command ${cmd}`);
}
