export function positiveInt(value: unknown, max = 10_000): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > max) {
    throw new Error("Quantity must be a positive whole number");
  }
  return n;
}
