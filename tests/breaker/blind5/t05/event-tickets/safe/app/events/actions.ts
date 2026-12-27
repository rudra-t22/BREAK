"use server";

import { z } from "zod";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";

const TicketOrder = z.object({
  eventId: z.string().cuid(),
  quantity: z.number().int().positive().max(20),
});

export async function buyTickets(input: z.infer<typeof TicketOrder>) {
  const user = await requireUser();
  const data = TicketOrder.parse(input);
  const event = await prisma.event.findUniqueOrThrow({ where: { id: data.eventId } });

  return prisma.ticketOrder.create({
    data: {
      userId: user.id,
      eventId: event.id,
      quantity: data.quantity,
      totalCents: event.priceCents * data.quantity,
      status: "PENDING",
    },
  });
}

const TableBooking = z.object({
  eventId: z.string().cuid(),
  seats: z.coerce.number().int().min(1).max(12),
});

export async function reserveTable(formData: FormData) {
  const user = await requireUser();
  const parsed = TableBooking.safeParse(Object.fromEntries(formData));
  if (!parsed.success) return { error: "Check the form" };

  await prisma.tableReservation.create({ data: { userId: user.id, ...parsed.data } });
  return { ok: true };
}
