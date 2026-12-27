"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

async function assertCanEdit(bookingId: string) {
  const session = await auth();
  const booking = await prisma.booking.findUnique({
    where: { id: bookingId },
    select: { guestId: true, listing: { select: { hostId: true } } },
  });
  const me = session?.user.id;
  if (!me || !booking || (booking.guestId !== me && booking.listing.hostId !== me)) {
    throw new Error("Booking not found");
  }
}

export async function cancelBooking(bookingId: string) {
  await assertCanEdit(bookingId);
  await prisma.booking.update({
    where: { id: bookingId },
    data: { status: "CANCELLED" },
  });
  revalidatePath("/bookings");
}

export async function getHostBooking(bookingId: string) {
  const session = await auth();
  if (!session) return null;
  return prisma.booking.findFirst({
    where: { id: bookingId, listing: { hostId: session.user.id } },
  });
}
