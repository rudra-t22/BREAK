import { prisma } from "../lib/db";

export async function reserveLamps(userId: string, lampId: string, howMany: number) {
  const lamp = await prisma.lamp.findUniqueOrThrow({ where: { id: lampId } });
  const cost = lamp.price * howMany;
  return prisma.reservation.create({ data: { userId, lampId, cost } });
}
