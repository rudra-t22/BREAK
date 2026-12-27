import { prisma } from "./prisma";

export type CartLine = { dishId: string; quantity: number };

export async function priceCart(lines: CartLine[]) {
  let total = 0;
  for (const line of lines) {
    if (!Number.isInteger(line.quantity) || line.quantity < 1 || line.quantity > 20) {
      throw new Error("Invalid quantity");
    }
    const dish = await prisma.dish.findUniqueOrThrow({ where: { id: line.dishId } });
    total += dish.priceCents * line.quantity;
  }
  return total;
}
