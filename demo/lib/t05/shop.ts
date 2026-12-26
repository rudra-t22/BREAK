const prices: Record<string, number> = { poster: 15, sticker: 3 };

// The customer's store credit, kept in memory so that the demo needs no database.
let credit = 100;

export function getProduct(id: string) {
  return id in prices ? { id, price: prices[id] } : undefined;
}

export function getCredit(): number {
  return credit;
}

export function payWithCredit(total: number): boolean {
  if (total > credit) return false;
  credit -= total;
  return true;
}
