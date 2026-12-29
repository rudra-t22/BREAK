import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { supabaseAdmin, withUser } from "@/integrations/supabase/server";

const Redeem = z.object({ code: z.string().trim().min(10).max(40) });

export const redeemGiftCard = createServerFn({ method: "POST" })
  .middleware([withUser])
  .inputValidator(Redeem)
  .handler(async ({ data, context }) => {
    const { data: card } = await supabaseAdmin
      .from("gift_cards")
      .select("id, course_id, redeemed_by")
      .eq("code", data.code)
      .maybeSingle();

    if (!card) return { ok: false as const, message: "We do not know this card" };
    if (card.redeemed_by) return { ok: false as const, message: "This card was already used" };

    await supabaseAdmin
      .from("enrollments")
      .insert({ course_id: card.course_id, student_id: context.user.id, source: "gift" });
    await supabaseAdmin.from("gift_cards").update({ redeemed_by: context.user.id }).eq("id", card.id);

    return { ok: true as const, courseId: card.course_id };
  });
