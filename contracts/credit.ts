import { z } from "zod";
import { canonicalJson, ed25519Holds } from "./canonical.ts";

/** A money amount with two decimals, as elsewhere: "1500.00". */
export const MoneySchema = z.string().regex(/^\d+\.\d{2}$/);
/** A yearly rate in percent with two decimals: "12.50" is 12.5%. */
export const RateSchema = z.string().regex(/^\d{1,3}\.\d{2}$/);
const Instant = z.string().datetime();
const Months = z.number().int().min(1).max(600);

export const CREDIT_PRODUCTS = ["operating_line", "term_loan"] as const;
export const FEE_TIMING = ["at_funding", "at_draw", "monthly", "late"] as const;
/** How a loan is repaid: interest each month and the principal at the end, or equal monthly payments. */
export const REPAYMENT_STRUCTURES = ["interest_only_balloon", "amortizing"] as const;
export const OfferRepaymentSchema = z
  .object({ structure: z.enum(REPAYMENT_STRUCTURES), frequency: z.literal("monthly"), firstDue: z.literal("one_month_after_signing"), dayCount: z.literal("actual_365") })
  .strict();

/** Steps a borrower mandate may reserve for a person. Signing is always reserved. */
export const MANDATE_APPROVALS = ["request_quote", "accept_quote", "sign"] as const;

const MoneyRange = z.object({ min: MoneySchema, max: MoneySchema }).strict();
const RateRange = z.object({ min: RateSchema, max: RateSchema }).strict();
const MonthRange = z.object({ minMonths: Months, maxMonths: Months }).strict();

export const OfferFeeSchema = z
  .object({ name: z.string().min(1).max(80), amount: MoneySchema.nullable(), rate: RateSchema.nullable(), charged: z.enum(FEE_TIMING) })
  .strict()
  .refine((fee) => (fee.amount === null) !== (fee.rate === null), "a fee is an amount or a rate");

export const OfferDisclosureSchema = z.object({ id: z.string().min(1).max(80), title: z.string().min(1).max(200), text: z.string().min(1), digest: z.string().regex(/^sha256:[0-9a-f]{64}$/) }).strict();

/** The fields Ripae signs. */
export const UnsignedOfferSchema = z
  .object({
    kind: z.literal("ripae-offer@v1"),
    offerId: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
    version: z.number().int().min(1),
    lawVersion: z.string().regex(/^sha256:[0-9a-f]{64}$/).nullable(),
    termsDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    lender: z.object({ name: z.string().min(1).max(200), party: z.string().nullable() }).strict(),
    originator: z.literal("ripae"),
    product: z.enum(CREDIT_PRODUCTS),
    currency: z.literal("USD"),
    amount: MoneyRange,
    price: z.object({ apr: RateSchema, allIn: RateSchema.nullable() }).strict(),
    fees: z.array(OfferFeeSchema).max(20),
    term: MonthRange,
    conditions: z.array(z.string().regex(/^fact:[a-z0-9-]+$/)).max(40),
    negotiable: z.object({ amount: MoneyRange.optional(), apr: RateRange.optional(), term: MonthRange.optional() }).strict(),
    disclosures: z.array(OfferDisclosureSchema).max(40),
    /** The text a guarantor signs separately, when this offer needs a personal guarantee. */
    guarantee: OfferDisclosureSchema.omit({ id: true }).optional(),
    /** How the loan is repaid. A quote computes its schedule from it. */
    repayment: OfferRepaymentSchema.optional(),
    /** A revolving line: principal repaid may be drawn again, up to the amount, until maturity. */
    revolving: z.boolean().optional(),
    issuedAt: Instant,
    expiresAt: Instant,
    sandbox: z.boolean(),
  })
  .strict();

export const OfferSchema = UnsignedOfferSchema.extend({ keyId: z.string().regex(/^sha256:[0-9a-f]{64}$/), signature: z.string().min(1) }).strict();

/** What a person at the borrower sets for its agents. */
export const CreditMandateTermsSchema = z
  .object({
    agents: z.union([z.literal("all"), z.array(z.string().min(1).max(200)).min(1).max(50)]),
    currency: z.literal("USD"),
    maxAmount: MoneySchema,
    maxApr: RateSchema,
    maxAllIn: RateSchema.nullable(),
    term: MonthRange,
    products: z.array(z.enum(CREDIT_PRODUCTS)).min(1),
    approvals: z.array(z.enum(MANDATE_APPROVALS)).refine((steps) => steps.includes("sign"), "signing always needs a person"),
    expiresAt: Instant,
  })
  .strict();

export const CreditMandateSchema = CreditMandateTermsSchema.extend({
  kind: z.literal("ripae-credit-mandate@v1"),
  party: z.string().min(1),
  instructionType: z.literal("set-mandate"),
  actor: z.literal("counterparty"),
  status: z.enum(["active", "revoked"]),
  setBy: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  setAt: Instant,
}).strict();

export type UnsignedOffer = z.infer<typeof UnsignedOfferSchema>;
export type Offer = z.infer<typeof OfferSchema>;
export type CreditMandateTerms = z.infer<typeof CreditMandateTermsSchema>;
export type CreditMandate = z.infer<typeof CreditMandateSchema>;

export interface OfferVerdict {
  valid: boolean;
  checks: { schema: boolean; key: boolean; signature: boolean; current: boolean };
  offer: Offer | null;
  notes: string[];
}

/**
 * Checks a signed ripae-offer@v1 against Ripae's published keys: the shape, that the signing key is published,
 * the Ed25519 signature over the canonical offer without keyId and signature, and that the offer has not expired at `at`.
 */
export function verifyOffer(offer: unknown, keys: ReadonlyArray<{ keyId: string; publicKey: string }>, at: string = new Date().toISOString()): OfferVerdict {
  const parsed = OfferSchema.safeParse(offer);
  const checks = { schema: parsed.success, key: false, signature: false, current: false };
  if (!parsed.success || offer === null || typeof offer !== "object" || Array.isArray(offer)) return { valid: false, checks, offer: null, notes: ["not a ripae-offer@v1"] };
  const { keyId, signature, ...unsigned } = offer as Record<string, unknown>;
  const key = keys.find((entry) => entry.keyId === keyId);
  checks.key = key !== undefined;
  checks.signature = key !== undefined && ed25519Holds(key.publicKey, canonicalJson(unsigned), String(signature));
  checks.current = parsed.data.expiresAt > at;
  const notes = [...(parsed.data.sandbox ? ["sandbox offer: for testing, not an offer of credit"] : []), ...(checks.current ? [] : [`expired at ${parsed.data.expiresAt}`])];
  return { valid: checks.key && checks.signature && checks.current, checks, offer: parsed.data, notes };
}
