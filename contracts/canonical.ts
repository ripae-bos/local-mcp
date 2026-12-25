import { createHash, createPublicKey, verify } from "node:crypto";

/** RFC 8785 for the values Ripae stores. Drop undefined, sort keys by UTF-16 code units, then JSON.stringify. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export function stableStringify(value: unknown): string {
  return `${JSON.stringify(sortValue(value), null, 2)}\n`;
}

export function sha256(text: string): string {
  return `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
}

export function contentDigest(value: unknown): string {
  return sha256(canonicalJson(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => sortValue(entry));
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entry]) => entry !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    return Object.fromEntries(entries.map(([key, entry]) => [key, sortValue(entry)]));
  }
  return value;
}

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** True when `signature` (base64) is a valid Ed25519 signature by the raw 32-byte `publicKey` (base64) over `message`. */
export function ed25519Holds(publicKey: string, message: string, signature: string): boolean {
  const raw = Buffer.from(publicKey, "base64");
  if (raw.length !== 32) return false;
  try {
    return verify(null, Buffer.from(message, "utf8"), createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" }), Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

/** ML-DSA-87 (FIPS 204, security category 5): a 2592-byte public key and a 4627-byte signature, with an empty context string. */
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
const ML_DSA_87_SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");

/**
 * True when `signature` (base64) is a valid ML-DSA-87 signature by the raw 2592-byte `publicKey` (base64) over `message`.
 * A runtime without ML-DSA cannot check one, so it answers false: a signature it cannot check does not hold.
 */
export function mlDsa87Holds(publicKey: string, message: string, signature: string): boolean {
  const raw = Buffer.from(publicKey, "base64");
  if (raw.length !== ML_DSA_87_PUBLIC_KEY_BYTES) return false;
  try {
    return verify(null, Buffer.from(message, "utf8"), createPublicKey({ key: Buffer.concat([ML_DSA_87_SPKI_PREFIX, raw]), format: "der", type: "spki" }), Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

/** The signature algorithms a verifier knows. A new one is added here and in `algorithmHolds`, and nowhere else. */
export const SIGNATURE_ALGORITHMS = ["ed25519", "ml-dsa-87"] as const;

export type SignatureAlgorithm = (typeof SIGNATURE_ALGORITHMS)[number];

export function isSignatureAlgorithm(value: unknown): value is SignatureAlgorithm {
  return typeof value === "string" && (SIGNATURE_ALGORITHMS as readonly string[]).includes(value);
}

/**
 * True when `publicKey` (base64) has the shape the algorithm gives its keys. A key's length belongs to its algorithm, so a new
 * algorithm adds its own case here and the callers that take a key do not change.
 */
export function publicKeyShapeHolds(algorithm: SignatureAlgorithm, publicKey: string): boolean {
  if (algorithm === "ed25519") return /^[A-Za-z0-9+/]{43}=$/.test(publicKey) && Buffer.from(publicKey, "base64").length === 32;
  if (algorithm === "ml-dsa-87") return Buffer.from(publicKey, "base64").length === ML_DSA_87_PUBLIC_KEY_BYTES && Buffer.from(publicKey, "base64").toString("base64") === publicKey;
  return false;
}

/**
 * True when `signature` holds under the algorithm it names. Every signature made before the field existed is Ed25519, so a
 * signature that names none is checked as Ed25519. One that names an algorithm this verifier does not know fails closed.
 */
export function algorithmHolds(algorithm: unknown, publicKey: string, message: string, signature: string): boolean {
  const named = algorithm === undefined ? "ed25519" : algorithm;
  if (named === "ed25519") return ed25519Holds(publicKey, message, signature);
  if (named === "ml-dsa-87") return mlDsa87Holds(publicKey, message, signature);
  return false;
}
