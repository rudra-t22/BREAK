"use server";
export async function redeem(prev: State, formData: FormData) {
  const code = formData.get("code") as string;
  const gift = await db.query.giftCards.findFirst({ where: eq(giftCards.code, code) });
  if (!gift || gift.redeemedAt) return { error: "no" };
  await db
    .update(giftCards)
    .set({ redeemedAt: new Date() })
    .where(eq(giftCards.id, gift.id));
}
