type Order = { id: string; status: "pending" | "paid" };

// Next.js can load this file once per page, so the list is shared through globalThis.
const shared = globalThis as { t06Orders?: Map<string, Order> };
const orders = (shared.t06Orders ??= new Map([["1001", { id: "1001", status: "pending" }]]));

// Kept in memory, but called like Prisma, so that the code looks like that of a real app.
export const db = {
  order: {
    create: async ({ data }: { data: Order }) => orders.set(data.id, data),
    findUnique: async ({ where }: { where: { id: string } }) => orders.get(where.id),
    update: async ({ where, data }: { where: { id: string }; data: Partial<Order> }) => {
      const order = orders.get(where.id);
      if (order) Object.assign(order, data);
      return order;
    },
  },
};
