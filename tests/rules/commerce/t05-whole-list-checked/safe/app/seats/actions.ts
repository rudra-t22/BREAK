"use server";
import { wholeNumber } from "@/lib/numbers";
export async function bookSeats(showId: string, formData: FormData) {
  const seats = wholeNumber(formData.get("seats"));
  const show = await prisma.show.findUniqueOrThrow({ where: { id: showId } });
  const total = show.price * seats;
  await prisma.booking.create({ data: { showId, seats, total } });
}
