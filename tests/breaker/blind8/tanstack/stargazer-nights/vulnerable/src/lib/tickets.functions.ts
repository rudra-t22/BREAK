import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { z } from "zod";
import { db, userFromRequest } from "./server/db.server";

async function applyPromo(code: string) {
  const { data: promo } = await db.from("promo_codes").select("*").eq("code", code.toUpperCase()).maybeSingle();
  if (!promo || promo.used_count >= promo.max_uses) return 0;

  await db.from("promo_codes").update({ used_count: promo.used_count + 1 }).eq("code", promo.code);
  return promo.percent_off as number;
}

export const bookSeats = createServerFn({ method: "POST" })
  .inputValidator(
    z.object({
      nightId: z.uuid(),
      seats: z.number(),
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

    const { count } = await db
      .from("target_votes")
      .select("id", { count: "exact", head: true })
      .eq("night_id", target.night_id)
      .eq("user_id", user.id);
    if (count) return { message: "You already voted for this night" };

    await db.from("target_votes").insert({ night_id: target.night_id, target_id: target.id, user_id: user.id });
    return { message: "Thanks for your vote" };
  });
