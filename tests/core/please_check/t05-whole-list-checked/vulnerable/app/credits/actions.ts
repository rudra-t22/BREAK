"use server";
export async function buyPacks(selection: Record<string, number>) {
  if (Object.keys(selection).some((n) => n.length < 1)) throw new Error("Invalid amount");
  const packs = await loadPacks(Object.keys(selection));
  const total = packs.reduce((sum, pack) => sum + pack.price * selection[pack.id], 0);
  return startPayment(total);
}
