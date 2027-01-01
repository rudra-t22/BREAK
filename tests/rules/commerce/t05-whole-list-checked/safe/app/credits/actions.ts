"use server";
export async function buyPacks(selection: Record<string, number>) {
  if (Object.values(selection).some((n) => !Number.isInteger(n) || n < 1)) throw new Error("Invalid amount");
  const packs = await loadPacks(Object.keys(selection));
  const total = packs.reduce((sum, pack) => sum + pack.price * selection[pack.id], 0);
  return startPayment(total);
}
