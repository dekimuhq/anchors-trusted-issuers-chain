#!/usr/bin/env node
// Founder side of the sealed seed export (pairs with seal-seed.mjs). Run it locally, with
// the key file in RAM (/dev/shm), never on a runner.
//
//   node seal-open.mjs keygen /dev/shm/seal.key
//       → writes a one-time X25519 private key (0600) and prints its public recipient
//   node seal-open.mjs open /dev/shm/seal.key sealed-seed.json > /dev/shm/chain-seed.b64
//       → writes the base64 seed to STDOUT only (redirect it into /dev/shm); status on stderr
//
// `open` checks the opened seed against the public key sealed with it and, when head.json is
// reachable (HEAD_FILE or ../chain/head.json), against publisher_key too.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { keygen, open, b64u, fromB64u } from "./lib/seal.mjs";

const [cmd, keyFile, sealedFile] = process.argv.slice(2);
const die = (msg) => {
  console.error(`seal-open: ${msg}`);
  process.exit(1);
};
if (!keyFile) die("usage: seal-open.mjs keygen <keyfile> | open <keyfile> <sealed.json>");
if (!keyFile.startsWith("/dev/shm/")) console.error("seal-open: warning: key file is not under /dev/shm (RAM)");

if (cmd === "keygen") {
  if (existsSync(keyFile)) die(`${keyFile} exists; refusing to overwrite a key`);
  const { priv, pub } = keygen();
  writeFileSync(keyFile, b64u(priv) + "\n", { mode: 0o600, flag: "wx" });
  console.log(b64u(pub));
} else if (cmd === "open") {
  if (!sealedFile) die("usage: seal-open.mjs open <keyfile> <sealed.json>");
  const priv = fromB64u(readFileSync(keyFile, "utf8").trim(), 32, "key file");
  const sealed = JSON.parse(readFileSync(sealedFile, "utf8"));
  const seed = open(sealed, priv);
  const headFile =
    process.env.HEAD_FILE ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "chain", "head.json");
  if (existsSync(headFile)) {
    const head = JSON.parse(readFileSync(headFile, "utf8"));
    if (head.publisher_key !== sealed.pub) die(`opened ${sealed.pub}, but head.json publisher_key is ${head.publisher_key}`);
    console.error(`seal-open: opened the seed for ${sealed.pub} (matches head.json publisher_key)`);
  } else {
    console.error(`seal-open: opened the seed for ${sealed.pub} (head.json not found; compare it yourself)`);
  }
  process.stdout.write(seed.toString("base64"));
  seed.fill(0);
} else {
  die(`unknown command ${cmd}`);
}
