export function wholeNumber(value: unknown): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) throw new Error("Enter a whole number");
  return n;
}
