export function seatTotal(unitAmount: number, seats: number) {
  if (!Number.isSafeInteger(seats) || seats < 1) {
    throw new RangeError("seats must be a positive whole number");
  }
  const discount = seats >= 25 ? 0.85 : 1;
  return Math.round(unitAmount * seats * discount);
}

export function formatMoney(cents: number) {
  return `$${(cents / 100).toFixed(2)}`;
}
