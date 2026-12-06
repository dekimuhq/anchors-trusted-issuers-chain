#!/usr/bin/env node
/**
 * Publisher-key rotation after a LOST seed (2026-12-06): mint, seal at birth, then publish.
 *
 * Run by the founder as ONE command with no placeholders (see docs/ideas/2026-12-03-secrets-custody.md):
 *   node scripts/rotate.mjs --escrow <file.age> --copy-to <existing dir>   (add --check first: preflight only)
 *
 * The seed never touches disk in the clear and is never printed. Nothing is ever deleted.
 * Every step gates the next, and the one irreversible step (overwriting the environment secret,
 * which GitHub never lets anyone read back) comes LAST of the ones that can fail:
 *   0. Preflight, all read-only. Refuses unless: head.json is validly signed and older than now;
 *      `age` and an authenticated `gh` run; the recipients file has >= 2 well-formed recipients
 *      (a single stale key would make the escrow unreadable); the escrow path and its sidecar do
 *      not exist; the copy dir exists; the `signing` environment is restricted to exactly `main`;
 *      `gh secret list --json` works; and NO SIGNING_KEY_BASE64 exists yet in the environment or at
 *      repo level (an existing seed is never overwritten without --force).
 *   1. Mint a seed in memory, build v<N+1> from the signed head (same issuer set, NEW publisher_key,
 *      previous_sha256 = hash of the old head), sign it, self-verify it.
 *   2. SEAL FIRST: `age -R <recipients>` to the escrow file, check it is a real age file, write a
 *      `.pub` sidecar naming the public key it belongs to, and copy both to --copy-to. A failed
 *      seal removes only the partial file it made and nothing remote was touched.
 *   3. Stage the chain files as `*.pending` (so a full disk or bad permission fails HERE, before
 *      the irreversible step).
 *   4. Set the environment secret and read it back (name present, updatedAt after this run began).
 *   5. Rename the pending files into place.
 * A failure after step 2 always leaves the escrow in place; after step 4 the message prints the exact
 * rename commands. The escrow can be opened with the founder's FIDO2 keys or the paper rescue key.
 * Test hooks (ROTATE_AGE_BIN / ROTATE_GH_BIN) are honoured ONLY when ROTATE_TEST=1.
 */
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, readSync, openSync, closeSync, renameSync, unlinkSync, statSync } from "node:fs";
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
const RECIPIENT_RE = /^(age1[0-9a-z-]{10,}|ssh-(ed25519|rsa) \S+( .*)?)$/;
const MIN_RECIPIENTS = 2;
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

/** Pure: the recipients a file declares (comments and blanks dropped), or a refusal reason. */
export function parseRecipients(text) {
  const lines = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const bad = lines.filter((l) => !RECIPIENT_RE.test(l));
  if (bad.length) return { ok: false, reason: `not a recipient: ${bad[0].slice(0, 24)}…` };
  if (new Set(lines).size < MIN_RECIPIENTS) return { ok: false, reason: `need at least ${MIN_RECIPIENTS} distinct recipients, found ${new Set(lines).size}` };
  return { ok: true, lines };
}

function run(bin, args, input) {
  const r = spawnSync(bin, args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
  return { ok: r.status === 0, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() };
}

function fail(msg) {
  throw new Error(msg);
}

function isAgeFile(p) {
  try {
    const fd = openSync(p, "r");
    const b = Buffer.alloc(AGE_MAGIC.length);
    readSync(fd, b, 0, b.length, 0);
    closeSync(fd);
    return b.toString("utf8") === AGE_MAGIC && statSync(p).size >= 100;
  } catch {
    return false;
  }
}

export async function rotate({
  chainDir,
  escrowPath,
  copyTo,
  recipientsPath,
  force = false,
  checkOnly = false, // preflight only: touches nothing, mints nothing
  copyFile = copyFileSync, // injectable so a test can corrupt the copy
  sameDeviceOk = false, // tests only: a second copy on the same disk protects nothing
  now = new Date(),
  ageBin = process.env.ROTATE_TEST === "1" && process.env.ROTATE_AGE_BIN ? process.env.ROTATE_AGE_BIN : "age",
  ghBin = process.env.ROTATE_TEST === "1" && process.env.ROTATE_GH_BIN ? process.env.ROTATE_GH_BIN : "gh",
}) {
  const startedMs = Date.now();
  // ---- 0. preflight (read-only) ----
  const entries = await loadChain(chainDir);
  if (!entries.length) fail("chain/ is empty, use genesis.mjs");
  const head = entries.at(-1).doc;
  if (!sigValid(head)) fail("head is not validly signed under its own publisher_key, refusing to carry it forward");
  if (!(now.getTime() > Date.parse(head.issued_at))) fail("the clock is behind the head's issued_at, refusing");
  if (!escrowPath) fail("--escrow <path> is required");
  const pubPath = `${escrowPath}.pub`;
  if (existsSync(escrowPath) || existsSync(pubPath)) fail(`escrow already exists (${escrowPath}), refusing to overwrite a sealed seed; move it aside first`);
  if (!existsSync(path.dirname(escrowPath))) fail(`escrow directory missing: ${path.dirname(escrowPath)}`);
  if (!copyTo || !existsSync(copyTo) || !statSync(copyTo).isDirectory()) fail(`--copy-to must be an existing directory (a second place for the sealed file): ${copyTo}`);
  if (!sameDeviceOk && statSync(copyTo).dev === statSync(path.dirname(escrowPath)).dev) fail(`--copy-to (${copyTo}) is on the same disk as the escrow: a second copy there protects nothing`);
  const copyEscrow = path.join(copyTo, path.basename(escrowPath));
  if (existsSync(copyEscrow)) fail(`${copyEscrow} already exists, refusing`);
  if (!recipientsPath || !existsSync(recipientsPath)) fail(`recipients file missing: ${recipientsPath}`);
  const rec = parseRecipients(readFileSync(recipientsPath, "utf8"));
  if (!rec.ok) fail(`recipients file ${recipientsPath}: ${rec.reason}`);
  if (!run(ageBin, ["--version"]).ok) fail("`age` is not runnable");
  // Proves every recipient line encrypts here (plugin on PATH, keys well-formed) before anything is minted.
  const dry = run(ageBin, ["-R", recipientsPath, "-o", "/dev/null"], "preflight\n");
  if (!dry.ok) fail(`a dry-run encrypt to ${recipientsPath} failed (is a recipient plugin such as age-plugin-fido2-hmac missing from PATH?): ${dry.err}`);
  if (!run(ghBin, ["auth", "status"]).ok) fail("`gh` is not authenticated");
  const env = run(ghBin, ["api", `repos/${CHAIN_REPO}/environments/${ENV_NAME}`]);
  if (!env.ok) fail(`environment ${ENV_NAME} not readable: ${env.err}`);
  const policy = JSON.parse(env.out).deployment_branch_policy;
  if (!policy || policy.custom_branch_policies !== true) fail(`environment ${ENV_NAME} is not restricted to selected branches`);
  const pols = run(ghBin, ["api", `repos/${CHAIN_REPO}/environments/${ENV_NAME}/deployment-branch-policies`, "--jq", '[.branch_policies[].name]|join(",")']);
  if (!pols.ok || pols.out !== "main") fail(`environment ${ENV_NAME} branch policy is "${pols.out}", expected exactly "main"`);
  for (const [where, args] of [
    [`${ENV_NAME} environment`, ["secret", "list", "--env", ENV_NAME, "-R", CHAIN_REPO, "--json", "name"]],
    ["repo level", ["secret", "list", "-R", CHAIN_REPO, "--json", "name"]],
  ]) {
    const l = run(ghBin, args);
    if (!l.ok) fail(`cannot list secrets at ${where}: ${l.err}`);
    let names;
    try {
      names = JSON.parse(l.out || "[]").map((x) => x.name);
    } catch {
      fail(`unreadable secret list at ${where}`);
    }
    if (names.includes(SECRET_NAME) && !force) fail(`${SECRET_NAME} already exists at ${where}: refusing to overwrite a seed that may still be recoverable (--force to override)`);
  }

  if (checkOnly) {
    log(`preflight OK (head v${head.version}, ${rec.lines.length} recipients, ${SECRET_NAME} absent): nothing was changed`);
    return { checked: true };
  }

  // ---- 1. mint + sign in memory ----
  const seedB64 = crypto.randomBytes(32).toString("base64");
  const privateKey = signerFromSeedB64(seedB64);
  const doc = buildRotated({ head, now, privateKey });

  // ---- 2. seal first, then a second copy ----
  const sealed = run(ageBin, ["-R", recipientsPath, "-o", escrowPath], seedB64);
  const cleanup = () => {
    for (const p of [escrowPath, pubPath]) {
      try {
        unlinkSync(p);
      } catch {
        /* nothing was written */
      }
    }
  };
  if (!sealed.ok) {
    cleanup();
    fail(`sealing failed, nothing was published: ${sealed.err}`);
  }
  if (!isAgeFile(escrowPath)) {
    cleanup();
    fail("escrow file is not a valid age file, nothing was published");
  }
  try {
    await writeFile(pubPath, `${doc.publisher_key}\n`);
    copyFile(escrowPath, copyEscrow);
    copyFile(pubPath, `${copyEscrow}.pub`);
  } catch (e) {
    fail(`escrow sealed at ${escrowPath} but the second copy failed (${e.message}); nothing remote changed. Move both files aside and re-run.`);
  }
  if (!isAgeFile(copyEscrow) || !readFileSync(copyEscrow).equals(readFileSync(escrowPath))) fail(`the copy at ${copyEscrow} is not an exact copy of the escrow; nothing remote changed. Move the escrow files aside and re-run.`);
  log(`seed sealed to ${escrowPath} and copied to ${copyEscrow} (key ${doc.publisher_key})`);

  // ---- 3. stage the chain files (a disk problem must fail before the irreversible step) ----
  const file = fileNameFor(doc);
  const body = JSON.stringify(doc, null, 2) + "\n";
  const docPath = path.join(chainDir, file);
  const headPath = path.join(chainDir, "head.json");
  try {
    await writeFile(`${docPath}.pending`, body);
    await writeFile(`${headPath}.pending`, body);
  } catch (e) {
    fail(`could not stage the chain files (${e.message}); nothing remote changed. The seed is SAFE in ${escrowPath}; move it aside and re-run.`);
  }

  const finish = `mv "${docPath}.pending" "${docPath}" && mv "${headPath}.pending" "${headPath}"`;
  log(`if this run is interrupted after the secret is set, finish by hand with: ${finish}`);

  // ---- 4. the irreversible step, read back ----
  const set = run(ghBin, ["secret", "set", SECRET_NAME, "--env", ENV_NAME, "-R", CHAIN_REPO], seedB64);
  if (!set.ok) fail(`gh secret set failed (${set.err}). The seed is SAFE in ${escrowPath}; staged files are *.pending in chain/ (delete them and re-run).`);
  const listed = run(ghBin, ["secret", "list", "--env", ENV_NAME, "-R", CHAIN_REPO, "--json", "name,updatedAt"]);
  let row;
  try {
    row = JSON.parse(listed.out || "[]").find((x) => x.name === SECRET_NAME);
  } catch {
    row = undefined;
  }
  if (!listed.ok || !row || Date.parse(row.updatedAt) < startedMs - 300_000) {
    fail(`${SECRET_NAME} not confirmed in the ${ENV_NAME} environment after set. The seed is SAFE in ${escrowPath}; do NOT re-run, tell Claude. If the secret did change, finish with: ${finish}`);
  }
  log(`${SECRET_NAME} set in the ${ENV_NAME} environment and read back (updated ${row.updatedAt})`);

  // ---- 5. rename into place ----
  try {
    renameSync(`${docPath}.pending`, docPath);
    renameSync(`${headPath}.pending`, headPath);
  } catch (e) {
    fail(`the secret is set but a rename failed (${e.message}). Finish by hand: ${finish}`);
  }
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
    copyTo: home(arg("--copy-to")),
    recipientsPath: home(arg("--recipients") ?? "~/Documents/box/manifest/age-recipients.txt"),
    force: process.argv.includes("--force"),
    checkOnly: process.argv.includes("--check"),
  });
  if (out.checked) return;
  log(`NEW publisher key: ${out.publisherKey}`);
  log("do NOT push chain/ yet: the pins must land first (tell Claude the key above). Next, in order:");
  log("  1. box vault push, then box vault verify (a tap each) so the escrow is in the vault");
  log("  2. send Claude the key above and wait for 'pins merged'");
  log("  3. only then: git checkout -b rotate-v5 && git add chain && git commit -m 'chain: publisher key rotation' && git push origin rotate-v5");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    process.stderr.write(`[rotate] ERROR: ${e.message}\n`);
    process.exit(1);
  });
}
