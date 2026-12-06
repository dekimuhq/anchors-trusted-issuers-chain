#!/usr/bin/env node
/**
 * Publisher-key rotation after a LOST seed (2026-12-06): mint, seal at birth, then publish.
 *
 * Run by the founder as ONE command with no placeholders:
 *   node scripts/rotate.mjs --escrow ~/.config/dekimu/escrow/trusted-issuers-chain-seed.age
 *
 * Every step gates the next, nothing is ever deleted, and the seed never touches disk in the
 * clear and is never printed:
 *   0. Preflight, all read-only: head.json is validly signed, `age` is on PATH, the recipients
 *      file has recipients, the escrow path does not exist yet, `gh` is authenticated, and the
 *      `signing` environment exists with a main-only branch policy.
 *   1. Mint a seed in memory, build v<N+1> from the signed head (same issuer set, the NEW
 *      publisher_key, previous_sha256 = hash of the old head so the chain stays linked),
 *      sign it, self-verify it.
 *   2. SEAL FIRST: `age -r <each recipient>` the seed to the escrow file, then check the file
 *      is a real age file. On any failure the partial file is removed and nothing remote was
 *      touched.
 *   3. Only then put the seed in the `signing` environment and read the name back from
 *      `gh secret list --env signing`.
 *   4. Only then write chain/<doc> and chain/head.json.
 * A failure after step 2 leaves the escrow file in place: it is the recovery copy.
 * Test hooks: ROTATE_AGE_BIN / ROTATE_GH_BIN (a fake binary), never set in real use.
 */
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readSync, openSync, closeSync, unlinkSync, statSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize } from "./lib/canonical.mjs";
import {
  VALIDITY_MS,
  base64UrlEncode,
  sha256OfCanonical,
  signerFromSeedB64,
  publisherKeyOf,
  sigValid,
  fileNameFor,
  loadChain,
} from "./republish.mjs";

export const CHAIN_REPO = "dekimuhq/anchors-trusted-issuers-chain";
const ENV_NAME = "signing";
const SECRET_NAME = "SIGNING_KEY_BASE64";
const AGE_MAGIC = "age-encryption.org/v1";
const log = (m) => process.stdout.write(`[rotate] ${m}\n`);

/** Pure: the rotated doc. Same issuers, next version, new key, linked to the old head. */
export function buildRotated({ head, now, privateKey }) {
  const newKey = publisherKeyOf(privateKey);
  if (newKey === head.publisher_key) throw new Error("new key equals the old publisher key, refusing");
  const unsigned = {
    ...head,
    version: head.version + 1,
    issued_at: now.toISOString(),
    valid_until: new Date(now.getTime() + VALIDITY_MS).toISOString(),
    publisher_key: newKey,
    previous_sha256: sha256OfCanonical(head),
    sig: null,
  };
  const signed = { ...unsigned, sig: base64UrlEncode(crypto.sign(null, Buffer.from(canonicalize(unsigned)), privateKey)) };
  if (canonicalize(signed.issuers) !== canonicalize(head.issuers)) throw new Error("issuer set changed while rotating, refusing");
  if (!sigValid(signed)) throw new Error("self-verify of the rotated doc failed");
  return signed;
}

function run(bin, args, input) {
  const r = spawnSync(bin, args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
  return { ok: r.status === 0, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() };
}

function fail(msg) {
  throw new Error(msg);
}

export async function rotate({
  chainDir,
  escrowPath,
  recipientsPath,
  now = new Date(),
  ageBin = process.env.ROTATE_AGE_BIN ?? "age",
  ghBin = process.env.ROTATE_GH_BIN ?? "gh",
}) {
  // ---- 0. preflight (read-only) ----
  const entries = await loadChain(chainDir);
  if (!entries.length) fail("chain/ is empty, use genesis.mjs");
  const head = entries.at(-1).doc;
  if (!sigValid(head)) fail("head is not validly signed under its own publisher_key, refusing to carry it forward");
  if (!escrowPath) fail("--escrow <path> is required");
  if (existsSync(escrowPath)) fail(`escrow file already exists: ${escrowPath}, refusing to overwrite a sealed seed`);
  if (!existsSync(path.dirname(escrowPath))) fail(`escrow directory missing: ${path.dirname(escrowPath)}`);
  if (!recipientsPath || !existsSync(recipientsPath)) fail(`recipients file missing: ${recipientsPath}`);
  const recipients = readFileSync(recipientsPath, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  if (!recipients.length) fail(`no recipients in ${recipientsPath}`);
  if (!run(ageBin, ["--version"]).ok) fail("`age` is not runnable");
  if (!run(ghBin, ["auth", "status"]).ok) fail("`gh` is not authenticated");
  const env = run(ghBin, ["api", `repos/${CHAIN_REPO}/environments/${ENV_NAME}`]);
  if (!env.ok) fail(`environment ${ENV_NAME} not readable: ${env.err}`);
  const policy = JSON.parse(env.out).deployment_branch_policy;
  if (!policy || policy.custom_branch_policies !== true) fail(`environment ${ENV_NAME} is not restricted to selected branches`);
  const pols = run(ghBin, [
    "api",
    `repos/${CHAIN_REPO}/environments/${ENV_NAME}/deployment-branch-policies`,
    "--jq",
    '[.branch_policies[].name]|join(",")',
  ]);
  if (!pols.ok || pols.out !== "main") fail(`environment ${ENV_NAME} branch policy is "${pols.out}", expected exactly "main"`);

  // ---- 1. mint + sign in memory ----
  const seedB64 = crypto.randomBytes(32).toString("base64");
  const privateKey = signerFromSeedB64(seedB64);
  const doc = buildRotated({ head, now, privateKey });

  // ---- 2. seal first ----
  const sealed = run(ageBin, ["-R", recipientsPath, "-o", escrowPath], seedB64);
  const cleanup = () => {
    try {
      unlinkSync(escrowPath);
    } catch {
      /* none was written */
    }
  };
  if (!sealed.ok) {
    cleanup();
    fail(`sealing failed, nothing was published: ${sealed.err}`);
  }
  let magic = "";
  try {
    const fd = openSync(escrowPath, "r");
    const b = Buffer.alloc(AGE_MAGIC.length);
    readSync(fd, b, 0, b.length, 0);
    closeSync(fd);
    magic = b.toString("utf8");
  } catch {
    /* handled below */
  }
  if (magic !== AGE_MAGIC || statSync(escrowPath).size < 100) {
    cleanup();
    fail("escrow file is not a valid age file, nothing was published");
  }
  log(`seed sealed to ${escrowPath} (${statSync(escrowPath).size} bytes)`);

  // ---- 3. only now: the environment secret, read back ----
  const set = run(ghBin, ["secret", "set", SECRET_NAME, "--env", ENV_NAME, "-R", CHAIN_REPO], seedB64);
  if (!set.ok) fail(`gh secret set failed (${set.err}). The seed is SAFE in ${escrowPath}; nothing else changed.`);
  const listed = run(ghBin, ["secret", "list", "--env", ENV_NAME, "-R", CHAIN_REPO, "--json", "name", "--jq", ".[].name"]);
  if (!listed.ok || !listed.out.split("\n").includes(SECRET_NAME)) {
    fail(`${SECRET_NAME} not visible in the ${ENV_NAME} environment after set. The seed is SAFE in ${escrowPath}.`);
  }
  log(`${SECRET_NAME} set in the ${ENV_NAME} environment and read back`);

  // ---- 4. only now: the chain files ----
  const file = fileNameFor(doc);
  const body = JSON.stringify(doc, null, 2) + "\n";
  await writeFile(path.join(chainDir, file), body);
  await writeFile(path.join(chainDir, "head.json"), body);
  log(`wrote chain/${file} and chain/head.json (version ${doc.version}, linked to v${head.version})`);
  return { doc, file, publisherKey: doc.publisher_key };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
}

async function main() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const home = (p) => p?.replace(/^~(?=\/)/, os.homedir());
  const out = await rotate({
    chainDir: path.join(here, "..", "chain"),
    escrowPath: home(arg("--escrow")),
    recipientsPath: home(arg("--recipients") ?? "~/Documents/box/manifest/age-recipients.txt"),
  });
  log(`NEW publisher key: ${out.publisherKey}`);
  log("next, in order:");
  log("  1. box vault push, then box vault verify (seals the escrow into the vault; a tap each)");
  log("  2. tell Claude the key above: the pins in the anchors library and verify.dekimu.com move to it");
  log(`  3. commit and push the chain/ changes (${out.file})`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    process.stderr.write(`[rotate] ERROR: ${e.message}\n`);
    process.exit(1);
  });
}
