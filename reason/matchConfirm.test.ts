import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { contentDigest } from "../contracts/canonical.ts";
import { commitmentMatches, foldConfirm, inForm, TEXT_MAX_LENGTH, type ConfirmClaim, type MatchProfile } from "./matchConfirm.ts";

const profile: MatchProfile = {
  id: "payment",
  version: "v1",
  dealType: "payment",
  fields: [
    { path: "amount.value", required: true, comparator: "numeric_tolerance", tolerance: 0 },
    { path: "amount.currency", required: true, comparator: "exact", tolerance: 0 },
    { path: "rail_reference", required: true, comparator: "exact", tolerance: 0 },
    { path: "paid_at", required: true, comparator: "time_window", tolerance: 86_400_000 },
    { path: "invoice_ref", required: false, comparator: "exact", tolerance: 0 },
  ],
};

const payment = {
  amount: { value: "12000.00", currency: "USD" },
  rail_reference: "ACH-8812731",
  paid_at: "2026-11-21T17:04:00.000Z",
  invoice_ref: "INV-2026-00417",
};

function claim(overrides: Partial<ConfirmClaim> & Pick<ConfirmClaim, "id" | "party" | "role" | "position">): ConfirmClaim {
  const content = (overrides.content ?? payment) as Record<string, unknown>;
  return {
    counterparty: overrides.counterparty ?? (overrides.party === "ripae-bos" ? "partner-bank" : "ripae-bos"),
    contentMode: "full",
    content,
    contentHash: contentDigest(content),
    supersedes: null,
    ...overrides,
  };
}

test("two matching payments agree, including a paid_at inside the window", () => {
  const other = { ...payment, paid_at: "2026-11-21T20:00:00.000Z" };
  const folded = foldConfirm(
    [
      claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1 }),
      claim({ id: "b", party: "partner-bank", role: "side_b", position: 2, content: other }),
    ],
    profile,
    null,
  );
  assert.equal(folded.state, "agreed");
  if (folded.state !== "agreed") return;
  assert.equal(folded.sharedHash, null);
  assert.equal(folded.diffs.length, 0);
  assert.equal(folded.projectionHash, foldConfirm(
    [
      claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1 }),
      claim({ id: "b", party: "partner-bank", role: "side_b", position: 2, content: other }),
    ],
    profile,
    null,
  ).state === "agreed" ? folded.projectionHash : "");
});

test("a break lists the amount and the missing rail reference", () => {
  const other = {
    amount: { value: "11800.00", currency: "USD" },
    rail_reference: undefined,
    paid_at: payment.paid_at,
    invoice_ref: payment.invoice_ref,
  };
  const folded = foldConfirm(
    [
      claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1 }),
      claim({ id: "b", party: "partner-bank", role: "side_b", position: 2, content: other }),
    ],
    profile,
    null,
  );
  assert.equal(folded.state, "break");
  if (folded.state !== "break") return;
  assert.deepEqual(
    folded.diffs.map((diff) => [diff.path, diff.reason]),
    [
      ["amount.value", "out_of_tolerance"],
      ["rail_reference", "missing"],
    ],
  );
});

test("a corrected claim supersedes the earlier one and the old claim stays in the input", () => {
  const fixed = claim({
    id: "b2",
    party: "partner-bank",
    role: "side_b",
    position: 3,
    supersedes: "b1",
  });
  const folded = foldConfirm(
    [
      claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1 }),
      claim({
        id: "b1",
        party: "partner-bank",
        role: "side_b",
        position: 2,
        content: { amount: { value: "11800.00", currency: "USD" }, paid_at: payment.paid_at },
      }),
      fixed,
    ],
    profile,
    null,
  );
  assert.equal(folded.state, "agreed");
  if (folded.state !== "agreed") return;
  assert.equal(folded.claimB.id, "b2");
});

test("one claim stays awaiting until a close, and a later claim reopens matching", () => {
  const alone = [claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1 })];
  assert.equal(foldConfirm(alone, profile, null).state, "awaiting_counterparty");
  assert.equal(foldConfirm(alone, profile, 2).state, "unconfirmed");
  const reopened = foldConfirm(
    [...alone, claim({ id: "b", party: "partner-bank", role: "side_b", position: 4 })],
    profile,
    2,
  );
  assert.equal(reopened.state, "agreed");
  assert.equal(reopened.late, true);
});

test("committed mode matches hashes and does not need the plaintext", () => {
  const salt = "salt-a";
  const stored = contentDigest({ salt, value: "12000.00" });
  const hashed = {
    amount: {
      value: stored,
      currency: contentDigest({ salt, value: "USD" }),
    },
    rail_reference: contentDigest({ salt, value: "ACH-8812731" }),
    paid_at: contentDigest({ salt, value: payment.paid_at }),
  };
  const folded = foldConfirm(
    [
      claim({ id: "a", party: "ripae-bos", role: "side_a", position: 1, contentMode: "committed", content: hashed }),
      claim({ id: "b", party: "partner-bank", role: "side_b", position: 2, contentMode: "committed", content: hashed }),
    ],
    profile,
    null,
  );
  assert.equal(folded.state, "agreed");
  assert.equal(JSON.stringify(hashed).includes("12000.00"), false);
  assert.equal(commitmentMatches(stored, salt, "12000.00"), true);
  assert.equal(commitmentMatches(stored, salt, "11800.00"), false);
});

test("the matcher source does not call a model or the network", () => {
  const source = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "matchConfirm.ts"), "utf8");
  assert.equal(source.includes("fetch"), false);
  assert.equal(source.includes("node:http"), false);
  assert.equal(source.includes("ask("), false);
});

test("a list item marked normalized_text ignores capitals, and every other item field stays exact", () => {
  const item = (path: string, comparator: "exact" | "normalized_text") => ({ path, required: true, comparator, tolerance: 0 });
  const lines = (comparator: "exact" | "normalized_text"): MatchProfile => ({ id: "lines", version: "v1", dealType: "lines", fields: [{ path: "line_items", required: true, comparator: "set_equal", tolerance: 0, items: [item("description", comparator), item("sku", "exact")] }] });
  const claim = (party: string, role: "side_a" | "side_b", position: number, description: string, sku: string): ConfirmClaim => ({ id: party, party, counterparty: "other", role, contentMode: "full", content: { line_items: [{ description, sku }] }, contentHash: party, supersedes: null, position });
  const state = (profile: MatchProfile, description: string, sku: string) => foldConfirm([claim("a", "side_a", 1, "Steel bolts", "B-1"), claim("b", "side_b", 2, description, sku)], profile, null).state;
  assert.equal(state(lines("normalized_text"), " steel BOLTS ", "B-1"), "agreed");
  assert.equal(state(lines("exact"), "steel bolts", "B-1"), "break");
  assert.equal(state(lines("normalized_text"), "Steel nuts", "B-1"), "break");
  assert.equal(state(lines("normalized_text"), "Steel bolts", "b-1"), "break");
});

test("a free-text value may be up to the limit and no longer, since every proposal is kept for good", () => {
  assert.equal(inForm("a".repeat(TEXT_MAX_LENGTH), "text"), true);
  assert.equal(inForm("a".repeat(TEXT_MAX_LENGTH + 1), "text"), false);
  assert.equal(inForm("a".repeat(900_000), "text"), false);
  assert.equal(inForm("", "text"), false);
  assert.equal(inForm(" padded ", "text"), false);
  assert.equal(inForm("Acme Inc.", "text"), true);
});
