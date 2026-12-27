"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function cancelBooking(bookingId: string) {
  const session = await auth();
  if (!session) return { error: "Please sign in" };

  await prisma.booking.update({
    where: { id: bookingId },
    data: { status: "CANCELLED" },
  });
  revalidatePath("/bookings");
  return { ok: true };
}

export async function getGuestDetails(formData: FormData) {
  const session = await auth();
  if (!session) return { error: "Please sign in" };

  const id = formData.get("bookingId") as string;
  const booking = await prisma.booking.findUnique({ where: { id } });
  if (!booking) return { error: "Booking not found" };
  return { ok: true, guest: booking.guestName, phone: booking.guestPhone };
}
