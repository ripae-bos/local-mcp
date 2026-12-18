import { canonicalJson, contentDigest } from "../contracts/canonical.ts";
import { isCommitment } from "./commitments.ts";

export const CONFIRM_COMPARATORS = ["exact", "numeric_tolerance", "time_window", "normalized_text", "hash_equal", "set_equal"] as const;

export type ConfirmComparator = (typeof CONFIRM_COMPARATORS)[number];

export const CONFIRM_FORMS = ["money", "currency", "utc", "text", "date", "decimal", "digest", "party"] as const;

export type ConfirmForm = (typeof CONFIRM_FORMS)[number];

export interface FieldRule {
  path: string;
  required: boolean;
  comparator: ConfirmComparator;
  tolerance: number;
  form?: ConfirmForm;
  /** A list field. Each element is an object with these fields, or a value in `form` when absent. */
  items?: FieldRule[];
  list?: boolean;
}

/** The longest a free-text field may be. Every proposal is kept on the ledger for good, and in memory. */
export const TEXT_MAX_LENGTH = 10_000;

/** One written form per value, so the same meaning signs the same bytes. */
export function inForm(value: unknown, form: ConfirmForm): boolean {
  if (typeof value !== "string") return false;
  if (form === "money") return /^\d+\.\d{2}$/.test(value) && !/^0\d/.test(value);
  if (form === "currency") return /^[A-Z]{3}$/.test(value);
  if (form === "utc") return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) && new Date(value).toISOString() === value;
  if (form === "date") return /^\d{4}-\d{2}-\d{2}$/.test(value) && new Date(`${value}T00:00:00.000Z`).toISOString().slice(0, 10) === value;
  if (form === "decimal") return /^(0|[1-9]\d*)(\.\d*[1-9])?$/.test(value);
  if (form === "digest") return /^sha256:[0-9a-f]{64}$/.test(value);
  if (form === "party") return /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(value) && value.length <= 63;
  return value.length > 0 && value.length <= TEXT_MAX_LENGTH && value === value.normalize("NFC").trim();
}

export function isListField(field: FieldRule): boolean {
  return field.list === true || field.items !== undefined;
}

/** A list value is in form when every element fits the item fields, or the list's own form. */
export function listInForm(value: unknown, field: FieldRule): boolean {
  if (!Array.isArray(value)) return false;
  if (field.required && value.length === 0) return false;
  return value.every((element) => {
    if (!field.items) return field.form === undefined || inForm(element, field.form);
    if (element === null || typeof element !== "object" || Array.isArray(element)) return false;
    const row = element as Record<string, unknown>;
    const listed = new Set(field.items.map((item) => item.path));
    if (Object.keys(row).some((key) => !listed.has(key))) return false;
    return field.items.every((item) => {
      const entry = row[item.path];
      if (entry === null || entry === undefined) return !item.required;
      return item.form === undefined || inForm(entry, item.form);
    });
  });
}

export interface MatchProfile {
  id: string;
  version: string;
  dealType: string;
  fields: FieldRule[];
  label?: string;
  description?: string;
  /** The roles a deal type names. A third side makes the deal three-sided. */
  sides?: { side_a: string; side_b: string; side_c?: string };
}

export interface ConfirmClaim {
  id: string;
  party: string;
  counterparty: string;
  /** Every other company in a three-sided deal. Absent in a two-sided one. */
  others?: string[];
  role: "side_a" | "side_b" | "side_c";
  contentMode: "full" | "committed";
  content: Record<string, unknown>;
  contentHash: string;
  supersedes: string | null;
  position: number;
}

export interface FieldDiff {
  path: string;
  valueA: unknown;
  valueB: unknown;
  /** In a three-sided deal, the two sides this difference is between. */
  sides?: [string, string];
  rule: string;
  reason: "missing" | "differs" | "out_of_tolerance";
}

export interface PassedField {
  path: string;
  valueA: unknown;
  valueB: unknown;
  /** The third side's value, in a three-sided deal. */
  valueC?: unknown;
}

export type ConfirmFold =
  | { state: "none"; late: false; diffs: [] }
  | { state: "awaiting_counterparty" | "unconfirmed"; late: boolean; claim: ConfirmClaim; claims: ConfirmClaim[]; diffs: [] }
  | {
      state: "agreed" | "break" | "unconfirmed_with_break";
      late: boolean;
      claimA: ConfirmClaim;
      claimB: ConfirmClaim;
      /** Present in a three-sided deal. */
      claimC?: ConfirmClaim;
      diffs: FieldDiff[];
      passed: PassedField[];
      projectionHash: string;
      sharedHash: string | null;
    };

/** Field match for one instruction. No clock, no model, no network. */
export function foldConfirm(claims: readonly ConfirmClaim[], profile: MatchProfile, windowPosition: number | null): ConfirmFold {
  const current = latestByParty(claims);
  const late = windowPosition !== null && current.some((claim) => claim.position > windowPosition);
  const windowApplies = windowPosition !== null && !late;
  if (current.length === 0) {
    return { state: "none", late: false, diffs: [] };
  }
  const expected = profile.sides?.side_c ? 3 : 2;
  if (current.length < expected) {
    const claim = current[0] as ConfirmClaim;
    return { state: windowApplies ? "unconfirmed" : "awaiting_counterparty", late, claim, claims: current, diffs: [] };
  }
  const claimA = current.find((claim) => claim.role === "side_a") ?? current[0];
  const claimB = current.find((claim) => claim.role === "side_b") ?? current.find((claim) => claim !== claimA) ?? current[1];
  const claimC = expected === 3 ? (current.find((claim) => claim.role === "side_c") ?? current.find((claim) => claim !== claimA && claim !== claimB)) : undefined;
  if (!claimA || !claimB || (expected === 3 && !claimC)) {
    return { state: "none", late: false, diffs: [] };
  }
  const compared = claimC ? compareThree(claimA, claimB, claimC, profile) : compareClaims(claimA, claimB, profile);
  const sharedHash = claimA.contentHash === claimB.contentHash && (!claimC || claimA.contentHash === claimC.contentHash) ? claimA.contentHash : null;
  if (compared.diffs.length === 0) {
    return {
      state: "agreed",
      late,
      claimA,
      claimB,
      ...(claimC ? { claimC } : {}),
      diffs: [],
      passed: compared.passed,
      projectionHash: projectionHash(profile, compared.passed),
      sharedHash,
    };
  }
  return {
    state: windowApplies ? "unconfirmed_with_break" : "break",
    late,
    claimA,
    claimB,
    ...(claimC ? { claimC } : {}),
    diffs: compared.diffs,
    passed: compared.passed,
    projectionHash: projectionHash(profile, compared.passed),
    sharedHash,
  };
}

export function commitmentMatches(stored: string, salt: string, value: unknown): boolean {
  return contentDigest({ salt, value }) === stored;
}

function latestByParty(claims: readonly ConfirmClaim[]): ConfirmClaim[] {
  const byParty = new Map<string, ConfirmClaim>();
  for (const claim of [...claims].sort((left, right) => left.position - right.position)) {
    byParty.set(claim.party, claim);
  }
  return [...byParty.values()];
}

function compareClaims(claimA: ConfirmClaim, claimB: ConfirmClaim, profile: MatchProfile): { diffs: FieldDiff[]; passed: PassedField[] } {
  const diffs: FieldDiff[] = [];
  const passed: PassedField[] = [];
  const committed = claimA.contentMode === "committed" || claimB.contentMode === "committed";
  for (const field of profile.fields) {
    const left = readPath(claimA.content, field.path);
    const right = readPath(claimB.content, field.path);
    const rule = fieldRule(field);
    if (!left.present && !right.present) {
      if (field.required) {
        diffs.push({ path: field.path, valueA: null, valueB: null, rule, reason: "missing" });
      }
      continue;
    }
    if (!left.present || !right.present) {
      diffs.push({ path: field.path, valueA: left.value, valueB: right.value, rule, reason: "missing" });
      continue;
    }
    const reason = fieldFails(left.value, right.value, field, committed);
    if (reason) {
      diffs.push({ path: field.path, valueA: left.value, valueB: right.value, rule, reason });
      continue;
    }
    passed.push({ path: field.path, valueA: left.value, valueB: right.value });
  }
  return { diffs, passed };
}

/**
 * Every pair of the three claims, because a tolerance rule is not transitive: A may match B and B match C while A does
 * not match C. A field passes when it passes in all three pairs. A difference names the pair it is between.
 */
function compareThree(claimA: ConfirmClaim, claimB: ConfirmClaim, claimC: ConfirmClaim, profile: MatchProfile): { diffs: FieldDiff[]; passed: PassedField[] } {
  const ab = compareClaims(claimA, claimB, profile);
  const ac = compareClaims(claimA, claimC, profile);
  const bc = compareClaims(claimB, claimC, profile);
  const diffs = [
    ...ab.diffs.map((diff) => ({ ...diff, sides: ["side_a", "side_b"] as [string, string] })),
    ...ac.diffs.map((diff) => ({ ...diff, sides: ["side_a", "side_c"] as [string, string] })),
    ...bc.diffs.map((diff) => ({ ...diff, sides: ["side_b", "side_c"] as [string, string] })),
  ];
  const inAc = new Set(ac.passed.map((field) => field.path));
  const inBc = new Map(bc.passed.map((field) => [field.path, field]));
  const passed = ab.passed.filter((field) => inAc.has(field.path) && inBc.has(field.path)).map((field) => ({ ...field, valueC: inBc.get(field.path)?.valueB }));
  return { diffs, passed };
}

function fieldFails(left: unknown, right: unknown, field: FieldRule, committed: boolean): FieldDiff["reason"] | null {
  if (committed || field.comparator === "hash_equal" || isCommitment(left) || isCommitment(right)) {
    return left === right ? null : "differs";
  }
  if (field.comparator === "exact") {
    return canonicalJson(left) === canonicalJson(right) ? null : "differs";
  }
  if (field.comparator === "set_equal") {
    return sortedList(left, field.items) === sortedList(right, field.items) ? null : "differs";
  }
  if (field.comparator === "normalized_text") {
    return normalizeText(left) === normalizeText(right) ? null : "differs";
  }
  if (field.comparator === "numeric_tolerance") {
    const a = minorUnits(left);
    const b = minorUnits(right);
    if (a === null || b === null) return "differs";
    return Math.abs(a - b) <= field.tolerance ? null : "out_of_tolerance";
  }
  const a = typeof left === "string" ? Date.parse(left) : Number.NaN;
  const b = typeof right === "string" ? Date.parse(right) : Number.NaN;
  if (Number.isNaN(a) || Number.isNaN(b)) return "differs";
  return Math.abs(a - b) <= field.tolerance ? null : "out_of_tolerance";
}

function projectionHash(profile: MatchProfile, passed: readonly PassedField[]): string {
  return contentDigest({
    dealType: profile.dealType,
    version: profile.version,
    fields: passed.map((field) => ({ path: field.path, valueA: field.valueA, valueB: field.valueB, ...(field.valueC === undefined ? {} : { valueC: field.valueC }) })),
  });
}

function fieldRule(field: FieldRule): string {
  if (field.comparator === "numeric_tolerance" || field.comparator === "time_window") {
    return `${field.comparator}:${field.tolerance}`;
  }
  return field.comparator;
}

function readPath(content: Record<string, unknown>, path: string): { present: boolean; value: unknown } {
  let current: unknown = content;
  for (const part of path.split(".")) {
    if (current === null || typeof current !== "object" || Array.isArray(current) || !Object.hasOwn(current, part)) {
      return { present: false, value: null };
    }
    current = (current as Record<string, unknown>)[part];
  }
  if (current === null || current === undefined) return { present: false, value: null };
  return { present: true, value: current };
}

/** The elements in a stable order. An item field the template marks `normalized_text` ignores capitals and outer spaces. */
function sortedList(value: unknown, items: readonly FieldRule[] = []): string | null {
  if (!Array.isArray(value)) return null;
  const folded = items.filter((item) => item.comparator === "normalized_text").map((item) => item.path);
  const fold = (entry: unknown): unknown => {
    if (folded.length === 0 || entry === null || typeof entry !== "object" || Array.isArray(entry)) return entry;
    return Object.fromEntries(Object.entries(entry).map(([key, held]) => [key, folded.includes(key) && typeof held === "string" ? normalizeText(held) : held]));
  };
  return canonicalJson(value.map((entry) => canonicalJson(fold(entry))).sort());
}

function normalizeText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  return value.normalize("NFC").trim().toLocaleLowerCase();
}

function minorUnits(value: unknown): number | null {
  if (typeof value !== "string" || !/^\d+\.\d{2}$/.test(value)) return null;
  const [whole, fraction] = value.split(".");
  return Number(whole) * 100 + Number(fraction);
}
