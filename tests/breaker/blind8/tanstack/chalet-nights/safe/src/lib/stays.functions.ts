import { createServerFn } from "@tanstack/react-start";
import Stripe from "stripe";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

const day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

export const createStay = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(
    z.object({
      chaletId: z.string().uuid(),
      arrival: day,
      departure: day,
    }),
  )
  .handler(async ({ data, context }) => {
    const nights = (Date.parse(data.departure) - Date.parse(data.arrival)) / 86_400_000;
    if (!Number.isInteger(nights) || nights < 1 || nights > 28) throw new Error("Choose 1 to 28 nights");

    const { data: chalet } = await supabaseAdmin
      .from("chalets")
      .select("night_price_cents")
      .eq("id", data.chaletId)
      .single();
    if (!chalet) throw new Error("Chalet not found");

    const { data: stay, error } = await supabaseAdmin
      .from("stays")
      .insert({
        chalet_id: data.chaletId,
        user_id: context.userId,
        arrival: data.arrival,
        departure: data.departure,
        total_cents: nights * chalet.night_price_cents,
      })
      .select("id")
      .single();
    if (error) throw new Error("Could not book these dates");
    return stay;
  });

export const getStay = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ stayId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const { data: stay } = await supabaseAdmin.from("stays").select("*, chalets(name)").eq("id", data.stayId).single();
    if (!stay || stay.user_id !== context.userId) return null;
    return stay;
  });

export const saveGuestNames = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ stayId: z.string().uuid(), guestNames: z.string().max(500) }))
  .handler(async ({ data, context }) => {
    await supabaseAdmin
      .from("stays")
      .update({ guest_names: data.guestNames })
      .match({ id: data.stayId, user_id: context.userId });
    return { ok: true };
  });

export const startPayment = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ stayId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const { data: stay } = await supabaseAdmin
      .from("stays")
      .select("id, total_cents")
      .eq("id", data.stayId)
      .eq("user_id", context.userId)
      .single();
    if (!stay) throw new Error("Stay not found");

    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      client_reference_id: stay.id,
      line_items: [
        {
          quantity: 1,
          price_data: { currency: "chf", unit_amount: stay.total_cents, product_data: { name: "Chalet stay" } },
        },
      ],
      success_url: `${process.env.SITE_URL}/stays/${stay.id}?paid=1`,
      cancel_url: `${process.env.SITE_URL}/stays/${stay.id}`,
    });
    await supabaseAdmin.from("stays").update({ stripe_session_id: session.id }).eq("id", stay.id);
    return { url: session.url };
  });

export const confirmPayment = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ stayId: z.string().uuid() }))
  .handler(async ({ data, context }) => {
    const { data: stay } = await supabaseAdmin
      .from("stays")
      .select("id, stripe_session_id")
      .eq("id", data.stayId)
      .eq("user_id", context.userId)
      .single();
    if (!stay?.stripe_session_id) throw new Error("No payment was started");

    // Ask Stripe itself, the page address proves nothing
    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
    const session = await stripe.checkout.sessions.retrieve(stay.stripe_session_id);
    if (session.payment_status !== "paid" || session.client_reference_id !== stay.id) {
      return { ok: false };
    }
    await supabaseAdmin.from("stays").update({ status: "paid" }).eq("id", stay.id);
    return { ok: true };
  });
