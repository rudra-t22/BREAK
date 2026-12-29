import { prisma } from "../lib/db";

export async function priceOf(lines: { id: string; amount: number }[]) {
  let sum = 0;
  for (const line of lines) {
    if (line.amount < 1) throw new Error("At least one");
    const lamp = await prisma.lamp.findUniqueOrThrow({ where: { id: line.id } });
    sum += lamp.price * line.amount;
  }
  return sum;
}
