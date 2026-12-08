import assert from "node:assert/strict";
import test from "node:test";
import type { CreditMandateTerms } from "../contracts/credit.ts";
import { checkFit } from "./creditFit.ts";

// Synthetic terms for the check only. They are not Ripae's prices.
const offer = {
  product: "operating_line" as const,
  currency: "USD" as const,
  amount: { min: "10000.00", max: "250000.00" },
  price: { apr: "14.00", allIn: "15.10" },
  term: { minMonths: 6, maxMonths: 24 },
  negotiable: { apr: { min: "12.50", max: "14.00" } },
  expiresAt: "2026-12-31T00:00:00.000Z",
};
const mandate: CreditMandateTerms = {
  agents: "all",
  currency: "USD",
  maxAmount: "100000.00",
  maxApr: "13.00",
  maxAllIn: null,
  term: { minMonths: 12, maxMonths: 36 },
  products: ["operating_line"],
  approvals: ["sign"],
  expiresAt: "2027-01-31T00:00:00.000Z",
};
const at = "2026-11-25T12:00:00.000Z";

test("an offer fits when its lowest negotiable rate is under the ceiling, and the window is what both allow", () => {
  assert.deepEqual(checkFit(offer, mandate, at), {
    fits: true,
    misses: [],
    window: { amount: { min: "10000.00", max: "100000.00" }, apr: { min: "12.50", max: "13.00" }, term: { minMonths: 12, maxMonths: 24 } },
  });
});

test("every field that does not fit is listed, with how far off it is", () => {
  const result = checkFit({ ...offer, amount: { min: "150000.00", max: "250000.00" }, negotiable: {} }, { ...mandate, term: { minMonths: 30, maxMonths: 36 }, products: ["term_loan"] }, at);
  assert.equal(result.fits, false);
  assert.deepEqual(
    result.misses.map((miss) => [miss.field, miss.by]),
    [
      ["product", null],
      ["amount", "50000.00"],
      ["apr", "1.00"],
      ["term", null],
    ],
  );
});

test("an expired offer or mandate does not fit, and an all-in ceiling needs a stated all-in cost", () => {
  assert.deepEqual(checkFit(offer, mandate, "2027-02-01T00:00:00.000Z").misses.map((miss) => miss.field), ["expiresAt", "mandateExpiresAt"]);
  assert.deepEqual(checkFit({ ...offer, price: { apr: "14.00", allIn: null } }, { ...mandate, maxAllIn: "16.00" }, at).misses.map((miss) => miss.field), ["allIn"]);
  assert.deepEqual(checkFit(offer, { ...mandate, maxAllIn: "15.00" }, at).misses, [{ field: "allIn", offer: "15.10", mandate: "15.00", by: "0.10" }]);
});

test("the same inputs give the same answer", () => {
  assert.deepEqual(checkFit(offer, mandate, at), checkFit(structuredClone(offer), structuredClone(mandate), at));
});
