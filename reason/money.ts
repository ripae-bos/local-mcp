/** An amount with exactly two decimals, such as "1500.00", in cents. Anything else is -1n. */
export function cents(amount: string): bigint {
  const match = /^(\d+)\.(\d{2})$/.exec(amount);
  if (!match?.[1] || !match[2]) {
    return -1n;
  }
  return BigInt(match[1]) * 100n + BigInt(match[2]);
}
