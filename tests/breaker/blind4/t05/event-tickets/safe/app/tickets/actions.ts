"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { currentUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { bookings, events, orders } from "@/lib/db/schema";

export async function buyTickets(formData: FormData) {
  const user = await currentUser();
  if (!user) throw new Error("Sign in first");

  const eventId = Number(formData.get("eventId"));
  const tickets = parseInt(formData.get("tickets") as string, 10);
  if (!(tickets >= 1 && tickets <= 10)) throw new Error("Choose 1 to 10 tickets");

  const [event] = await db.select().from(events).where(eq(events.id, eventId));
  const totalCents = event.priceCents * tickets;
  await db.insert(bookings).values({ userId: user.id, eventId, totalCents });
  revalidatePath("/tickets");
}

export async function reserveSeats(eventId: number, seats: number) {
  const user = await currentUser();
  if (!user) throw new Error("Sign in first");
  if (!Number.isInteger(seats) || seats <= 0) throw new Error("Invalid seat count");

  await db.insert(bookings).values({ userId: user.id, eventId, seats });
}

export async function orderShirts(_prev: unknown, formData: FormData) {
  const user = await currentUser();
  if (!user) return { error: "Sign in first" };

  const eventId = Number(formData.get("eventId"));
  const shirts = Number(formData.get("shirts"));
  if (!Number.isSafeInteger(shirts) || shirts < 1) return { error: "Enter a number" };

  await db.insert(orders).values({ userId: user.id, eventId, shirts });
  return { ok: true };
}
