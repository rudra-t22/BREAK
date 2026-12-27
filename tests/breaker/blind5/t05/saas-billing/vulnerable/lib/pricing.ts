export function seatTotal(unitAmount: number, seats: number) {
  const discount = seats >= 25 ? 0.85 : 1;
  return Math.round(unitAmount * seats * discount);
}

export function formatMoney(cents: number) {
  return `$${(cents / 100).toFixed(2)}`;
}
