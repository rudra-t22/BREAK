import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { z } from "zod";
import { db, userFromRequest } from "./server/db.server";

async function applyPromo(code: string) {
  // One UPDATE statement counts the use, so parallel requests cannot share it
  const { data: percentOff } = await db.rpc("use_promo", { p_code: code });
  return (percentOff as number | null) ?? 0;
}

export const bookSeats = createServerFn({ method: "POST" })
  .inputValidator(
    z.object({
      nightId: z.uuid(),
      seats: z.number().int().min(1).max(10),
      promoCode: z.string().max(40).optional(),
    }),
  )
  .handler(async ({ data }) => {
    const user = await userFromRequest(getRequest());
    if (!user) throw new Error("Sign in to book");

    const { data: night } = await db
      .from("nights").select("id, seat_price_cents").eq("id", data.nightId).eq("cancelled", false).single();
    if (!night) throw new Error("This night is not available");

    const percentOff = data.promoCode ? await applyPromo(data.promoCode) : 0;
    const total = Math.round(data.seats * night.seat_price_cents * (1 - percentOff / 100));

    const { data: ticket, error } = await db
      .from("tickets")
      .insert({ night_id: night.id, user_id: user.id, seats: data.seats, total_cents: total })
      .select("id")
      .single();
    if (error) throw new Error("Booking failed");

    const response = await fetch(process.env.CHECKOUT_API_URL!, {
      method: "POST",
      headers: { Authorization: `Bearer ${process.env.CHECKOUT_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ custom_price: total, custom_data: { ticket_id: ticket.id } }),
    });
    if (!response.ok) throw new Error("Checkout is not available right now");
    const checkout = await response.json();
    return { checkoutUrl: checkout.url as string };
  });

export const voteForTarget = createServerFn({ method: "POST" })
  .inputValidator(z.object({ targetId: z.uuid() }))
  .handler(async ({ data }) => {
    const user = await userFromRequest(getRequest());
    if (!user) throw new Error("Sign in to vote");

    const { data: target } = await db.from("targets").select("id, night_id").eq("id", data.targetId).single();
    if (!target) throw new Error("Unknown target");

    const { error } = await db
      .from("target_votes")
      .insert({ night_id: target.night_id, target_id: target.id, user_id: user.id });
    if (error?.code === "23505") return { message: "You already voted for this night" };
    if (error) throw new Error("Your vote was not counted");
    return { message: "Thanks for your vote" };
  });
