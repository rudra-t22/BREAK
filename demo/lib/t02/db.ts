export type Order = { id: string; userId: string; item: string; address: string };

const orders: Order[] = [
  { id: "1001", userId: "u1", item: "Desk lamp", address: "1 Alex Street" },
  { id: "1002", userId: "u2", item: "Headphones", address: "2 Sam Street" },
];

// Works like the Prisma database client, but keeps the orders in memory.
export const db = {
  order: {
    async findUnique({ where }: { where: { id: string } }) {
      return orders.find((order) => order.id === where.id) ?? null;
    },
    async findFirst({ where }: { where: { id: string; userId: string } }) {
      return orders.find((o) => o.id === where.id && o.userId === where.userId) ?? null;
    },
  },
};
