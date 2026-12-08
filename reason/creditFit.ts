import type { CreditMandateTerms, UnsignedOffer } from "../contracts/credit.ts";
import { cents } from "./money.ts";

export interface FitMiss {
  field: "expiresAt" | "mandateExpiresAt" | "product" | "currency" | "amount" | "apr" | "allIn" | "term";
  offer: string;
  mandate: string;
  by: string | null;
}

export interface FitWindow {
  amount: { min: string; max: string };
  apr: { min: string; max: string };
  term: { minMonths: number; maxMonths: number };
}

export type FitResult = { fits: true; misses: []; window: FitWindow } | { fits: false; misses: FitMiss[]; window: null };

type OfferTerms = Pick<UnsignedOffer, "product" | "currency" | "amount" | "price" | "term" | "negotiable" | "expiresAt">;

/** Hundredths of a percent. "12.50" is 1250n. */
export function rateUnits(rate: string): bigint {
  return cents(rate);
}

/**
 * Whether an offer can produce terms inside a borrower's mandate. Pure: reads only its arguments.
 * A fit says the offer and the mandate overlap. It is not a quote and not an approval.
 */
export function checkFit(offer: OfferTerms, mandate: CreditMandateTerms, at: string): FitResult {
  const misses: FitMiss[] = [];
  if (offer.expiresAt <= at) misses.push({ field: "expiresAt", offer: offer.expiresAt, mandate: at, by: null });
  if (mandate.expiresAt <= at) misses.push({ field: "mandateExpiresAt", offer: at, mandate: mandate.expiresAt, by: null });
  if (!mandate.products.includes(offer.product)) misses.push({ field: "product", offer: offer.product, mandate: mandate.products.join(","), by: null });
  if (offer.currency !== mandate.currency) misses.push({ field: "currency", offer: offer.currency, mandate: mandate.currency, by: null });

  const smallest = cents(offer.amount.min);
  const ceiling = cents(mandate.maxAmount);
  if (smallest > ceiling) misses.push({ field: "amount", offer: offer.amount.min, mandate: mandate.maxAmount, by: fromUnits(smallest - ceiling) });

  const lowestApr = offer.negotiable.apr?.min ?? offer.price.apr;
  if (rateUnits(lowestApr) > rateUnits(mandate.maxApr)) {
    misses.push({ field: "apr", offer: lowestApr, mandate: mandate.maxApr, by: fromUnits(rateUnits(lowestApr) - rateUnits(mandate.maxApr)) });
  }
  if (mandate.maxAllIn !== null) {
    if (offer.price.allIn === null) misses.push({ field: "allIn", offer: "not stated", mandate: mandate.maxAllIn, by: null });
    else if (rateUnits(offer.price.allIn) > rateUnits(mandate.maxAllIn)) {
      misses.push({ field: "allIn", offer: offer.price.allIn, mandate: mandate.maxAllIn, by: fromUnits(rateUnits(offer.price.allIn) - rateUnits(mandate.maxAllIn)) });
    }
  }

  const termMin = Math.max(offer.term.minMonths, mandate.term.minMonths);
  const termMax = Math.min(offer.term.maxMonths, mandate.term.maxMonths);
  if (termMin > termMax) {
    misses.push({ field: "term", offer: `${offer.term.minMonths}-${offer.term.maxMonths} months`, mandate: `${mandate.term.minMonths}-${mandate.term.maxMonths} months`, by: null });
  }

  if (misses.length > 0) return { fits: false, misses, window: null };
  const largest = cents(offer.amount.max) < ceiling ? offer.amount.max : mandate.maxAmount;
  const highestApr = rateUnits(offer.negotiable.apr?.max ?? offer.price.apr) < rateUnits(mandate.maxApr) ? (offer.negotiable.apr?.max ?? offer.price.apr) : mandate.maxApr;
  return { fits: true, misses: [], window: { amount: { min: offer.amount.min, max: largest }, apr: { min: lowestApr, max: highestApr }, term: { minMonths: termMin, maxMonths: termMax } } };
}

function fromUnits(units: bigint): string {
  const whole = units / 100n;
  const part = (units % 100n).toString().padStart(2, "0");
  return `${whole}.${part}`;
}
