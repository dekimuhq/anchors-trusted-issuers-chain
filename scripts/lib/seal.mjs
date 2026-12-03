// Sealed transfer of a 32-byte Ed25519 seed to a one-time X25519 recipient.
// node:crypto only, no dependencies (the job that runs this holds the root seed).
//
//   shared = X25519(ephemeral, recipient)
//   key    = HKDF-SHA256(shared, salt = epk || rpk, info = "dekimu-seal-v1", 32)
//   ct,tag = AES-256-GCM(key, iv[12], seed, aad = "<alg>|<ed25519 public key of the seed>")
//
// The sealed JSON names the seed's PUBLIC key (`pub`), so the opener can prove it got
// the right seed without anyone printing it. Audit 2026-12-03 C-15 / founder step F3.
import crypto from "node:crypto";

export const SEAL_ALG = "x25519-hkdf-sha256-aes256gcm";
const INFO = Buffer.from("dekimu-seal-v1");
const X25519_SPKI = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

export const b64u = (bytes) => Buffer.from(bytes).toString("base64url");

/** Strict base64url decode with an exact length; never echoes the input. */
export function fromB64u(s, len, what) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) throw new Error(`${what}: not base64url`);
  const b = Buffer.from(s, "base64url");
  if (b.length !== len) throw new Error(`${what}: expected ${len} bytes, got ${b.length}`);
  return b;
}

const xPub = (raw) => crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI, raw]), format: "der", type: "spki" });
const xPriv = (raw) => crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8, raw]), format: "der", type: "pkcs8" });
const rawPub = (k) => k.export({ format: "der", type: "spki" }).subarray(-32);
const rawPriv = (k) => k.export({ format: "der", type: "pkcs8" }).subarray(-32);
const kdf = (shared, epk, rpk) => Buffer.from(crypto.hkdfSync("sha256", shared, Buffer.concat([epk, rpk]), INFO, 32));
const aad = (pub) => Buffer.from(`${SEAL_ALG}|${pub}`);

/** `ed25519:<base64url raw public key>` of a raw 32-byte seed (same form as head.json publisher_key). */
export function ed25519PublicKey(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) throw new Error("seed must be 32 bytes");
  const k = crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8, seed]), format: "der", type: "pkcs8" });
  return `ed25519:${b64u(rawPub(crypto.createPublicKey(k)))}`;
}

/** One-time recipient keypair (raw 32-byte private + public). */
export function keygen() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("x25519");
  return { priv: rawPriv(privateKey), pub: rawPub(publicKey) };
}

export const recipientOf = (privRaw) => rawPub(crypto.createPublicKey(xPriv(privRaw)));

export function seal(seed, recipientRaw) {
  // X25519 ignores bit 255 but the HKDF salt does not, so such a recipient could never open it.
  if (!Buffer.isBuffer(recipientRaw) || recipientRaw.length !== 32 || recipientRaw[31] & 0x80) {
    throw new Error("recipient is not a canonical X25519 public key");
  }
  const pub = ed25519PublicKey(seed);
  const eph = crypto.generateKeyPairSync("x25519");
  const epk = rawPub(eph.publicKey);
  const key = kdf(crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: xPub(recipientRaw) }), epk, recipientRaw);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(aad(pub));
  const ct = Buffer.concat([c.update(seed), c.final()]);
  return { v: 1, alg: SEAL_ALG, pub, epk: b64u(epk), iv: b64u(iv), ct: b64u(ct), tag: b64u(c.getAuthTag()) };
}

/** Returns the raw seed. Throws on any mismatch (wrong key, tampering, wrong seed). */
export function open(sealed, privRaw) {
  if (!sealed || sealed.v !== 1 || sealed.alg !== SEAL_ALG || typeof sealed.pub !== "string") {
    throw new Error("unknown sealed format");
  }
  const epk = fromB64u(sealed.epk, 32, "epk");
  const key = kdf(crypto.diffieHellman({ privateKey: xPriv(privRaw), publicKey: xPub(epk) }), epk, recipientOf(privRaw));
  const d = crypto.createDecipheriv("aes-256-gcm", key, fromB64u(sealed.iv, 12, "iv"));
  d.setAAD(aad(sealed.pub));
  d.setAuthTag(fromB64u(sealed.tag, 16, "tag"));
  const seed = Buffer.concat([d.update(fromB64u(sealed.ct, 32, "ct")), d.final()]);
  if (ed25519PublicKey(seed) !== sealed.pub) throw new Error("opened seed does not match the sealed public key");
  return seed;
}
