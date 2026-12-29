import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const reserveTool = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input) =>
    z
      .object({
        toolId: z.string().uuid(),
        startsOn: z.string().date(),
        days: z.number().int().min(1).max(14),
      })
      .parse(input),
  )
  .handler(async ({ data, context }) => {
    const { data: tool } = await supabaseAdmin
      .from("tools")
      .select("id, name, available, daily_rate")
      .eq("id", data.toolId)
      .single();
    if (!tool?.available) throw new Error("This tool is out right now");

    const { data: reservation, error } = await supabaseAdmin.from("reservations").insert({
      tool_id: tool.id,
      member_id: context.userId,
      starts_on: data.startsOn,
      days: data.days,
      amount_due: tool.daily_rate * data.days,
    }).select("id, amount_due").single();
    if (error) throw new Error("Could not reserve this tool");
    return reservation;
  });

export const orderSupplies = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input) =>
    z.object({ supplyId: z.string().uuid(), quantity: z.number().int().positive().max(50) }).parse(input),
  )
  .handler(async ({ data, context }) => {
    const { data: supply } = await supabaseAdmin
      .from("supplies")
      .select("id, unit_price")
      .eq("id", data.supplyId)
      .single();
    if (!supply) throw new Error("Unknown supply");

    const { error } = await supabaseAdmin.from("supply_orders").insert({
      supply_id: supply.id,
      member_id: context.userId,
      quantity: data.quantity,
      amount_due: supply.unit_price * data.quantity,
    });
    if (error) throw new Error("Could not add supplies to your tab");
    return { ok: true };
  });

export const listMyReservations = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { data } = await context.supabase
      .from("reservations")
      .select("id, starts_on, days, amount_due, tools(name)")
      .order("starts_on");
    return data ?? [];
  });

export const cancelReservation = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input) => z.object({ reservationId: z.string().uuid() }).parse(input))
  .handler(async ({ data, context }) => {
    const { data: removed, error } = await supabaseAdmin
      .from("reservations")
      .delete()
      .eq("id", data.reservationId)
      .eq("member_id", context.userId)
      .select("id");
    if (error || removed.length === 0) throw new Error("Could not cancel");
    return { ok: true };
  });
