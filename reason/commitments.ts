import { createHmac } from "node:crypto";
import { canonicalJson, contentDigest } from "../contracts/canonical.ts";
import type { ConfirmForm, FieldRule, MatchProfile } from "./matchConfirm.ts";

/** A committed field's value in content: `commit:` and the salted digest of the field's normalized value. */
export const COMMITMENT = /^commit:sha256:[0-9a-f]{64}$/;

/** In a hybrid draft these forms stay in full: amounts, currency, dates and times, and the parties. Everything else is committed. */
export const HYBRID_FULL_FORMS: readonly ConfirmForm[] = ["money", "currency", "date", "utc", "party"];

export type ContentMode = "full" | "hybrid" | "committed";

/**
 * The content field that keeps a record's public fingerprints from being guessed. It is random, it is matched like any
 * other field, and only the companies in the deal see it.
 */
export const RECORD_SALT = "record_salt";

export function isCommitment(value: unknown): value is string {
  return typeof value === "string" && COMMITMENT.test(value);
}

/** The paths a hybrid draft commits. A list field is committed whole. */
export function hybridPaths(profile: MatchProfile): string[] {
  return profile.fields.filter((field) => field.path !== RECORD_SALT && (field.items !== undefined || field.list === true || field.form === undefined || !HYBRID_FULL_FORMS.includes(field.form))).map((field) => field.path);
}

/** Every path a fully committed draft commits. Party ids stay in full, because Ripae routes the deal by them. */
export function committedPaths(profile: MatchProfile): string[] {
  return profile.fields.filter((field) => field.form !== "party" && field.path !== RECORD_SALT).map((field) => field.path);
}

/**
 * One field's salt. Both companies derive it from a deal secret they share between themselves and never send to Ripae.
 * Disclosing one field shows its salt only, so the other committed fields stay hidden.
 */
export function fieldSalt(dealSecret: string, dealId: string, path: string): string {
  return createHmac("sha256", dealSecret).update(`ripae-field-salt@v1\0${dealId}\0${path}`).digest("hex");
}

/** The commitment to one value. Set lists are sorted and normalized text is folded first, so the same meaning commits the same way. */
export function commitField(field: FieldRule, value: unknown, salt: string): string {
  return `commit:${contentDigest({ salt, value: normalizedForCommit(field, value) })}`;
}

/** Replaces the value at each path with its commitment. Absent fields stay absent. */
export function commitContent(input: { profile: MatchProfile; dealId: string; dealSecret: string; content: Record<string, unknown>; paths: readonly string[] }): Record<string, unknown> {
  const out = structuredClone(input.content);
  for (const path of input.paths) {
    const field = input.profile.fields.find((entry) => entry.path === path);
    if (!field) throw new Error(`no field ${path} in ${input.profile.dealType}`);
    const holder = parentOf(out, path);
    const key = path.split(".").at(-1) as string;
    if (!holder || holder[key] === undefined || holder[key] === null || isCommitment(holder[key])) continue;
    holder[key] = commitField(field, holder[key], fieldSalt(input.dealSecret, input.dealId, path));
  }
  return out;
}

/** Selective disclosure: the value and salt someone shows for one field give the commitment in the record. */
export function disclosureHolds(input: { field: FieldRule; value: unknown; salt: string; commitment: unknown }): boolean {
  return isCommitment(input.commitment) && /^[0-9a-f]{64}$/.test(input.salt) && commitField(input.field, input.value, input.salt) === input.commitment;
}

/** The paths of a content object that hold commitments, in profile order. */
export function commitmentsIn(content: Record<string, unknown>, profile: MatchProfile): string[] {
  return profile.fields.filter((field) => isCommitment(valueAt(content, field.path))).map((field) => field.path);
}

export function contentModeOf(content: Record<string, unknown>, profile: MatchProfile): ContentMode {
  const committed = commitmentsIn(content, profile).length;
  if (committed === 0) return "full";
  const present = profile.fields.filter((field) => field.form !== "party" && valueAt(content, field.path) !== undefined && valueAt(content, field.path) !== null).length;
  return committed === present ? "committed" : "hybrid";
}

function normalizedForCommit(field: FieldRule, value: unknown): unknown {
  if (field.comparator === "set_equal" && Array.isArray(value)) return [...value].sort((left, right) => (canonicalJson(left) < canonicalJson(right) ? -1 : canonicalJson(left) > canonicalJson(right) ? 1 : 0));
  if (field.comparator === "normalized_text" && typeof value === "string") return value.normalize("NFC").trim().toLocaleLowerCase();
  return value;
}

function valueAt(content: Record<string, unknown>, path: string): unknown {
  let current: unknown = content;
  for (const part of path.split(".")) {
    if (current === null || typeof current !== "object" || Array.isArray(current) || !Object.hasOwn(current, part)) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function parentOf(content: Record<string, unknown>, path: string): Record<string, unknown> | null {
  let current: unknown = content;
  for (const part of path.split(".").slice(0, -1)) {
    if (current === null || typeof current !== "object" || Array.isArray(current)) return null;
    current = (current as Record<string, unknown>)[part];
  }
  return current !== null && typeof current === "object" && !Array.isArray(current) ? (current as Record<string, unknown>) : null;
}
