type Order = { id: number; productId: string; total: number };

const products = [{ id: "mug", name: "Coffee mug", price: 20 }];
const orders: Order[] = [];

// Kept in memory, but called like Prisma, so that the routes look like those of a real app.
export const db = {
  product: {
    findUnique: async ({ where }: { where: { id: string } }) =>
      products.find((product) => product.id === where.id),
  },
  order: {
    create: async ({ data }: { data: Omit<Order, "id"> }) => {
      const order = { id: orders.length + 1, ...data };
      orders.push(order);
      return order;
    },
  },
};
