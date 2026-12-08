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
