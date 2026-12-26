type GiftCard = { code: string; amount: number; used: boolean };

const giftCards = new Map<string, GiftCard>([
  ["WELCOME10", { code: "WELCOME10", amount: 10, used: false }],
]);

// Kept in memory, but called like Prisma. As in a real database, each call is one step, and
// other requests can come in between two steps.
export const db = {
  giftCard: {
    create: async ({ data }: { data: GiftCard }) => giftCards.set(data.code, data),
    findUnique: async ({ where }: { where: { code: string } }) => {
      const card = giftCards.get(where.code);
      return card && { ...card };
    },
    update: async ({ where, data }: { where: { code: string }; data: Partial<GiftCard> }) => {
      Object.assign(giftCards.get(where.code) ?? {}, data);
    },
    updateMany: async ({
      where,
      data,
    }: {
      where: { code: string; used: boolean };
      data: Partial<GiftCard>;
    }) => {
      const card = giftCards.get(where.code);
      if (!card || card.used !== where.used) return { count: 0 };
      Object.assign(card, data);
      return { count: 1 };
    },
  },
};
