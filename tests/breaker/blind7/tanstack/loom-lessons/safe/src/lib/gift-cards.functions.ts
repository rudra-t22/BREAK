import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { supabaseAdmin, withUser } from "@/integrations/supabase/server";

const Redeem = z.object({ code: z.string().trim().min(10).max(40) });

export const redeemGiftCard = createServerFn({ method: "POST" })
  .middleware([withUser])
  .inputValidator(Redeem)
  .handler(async ({ data, context }) => {
    // One UPDATE both checks and takes the card, so only one request can win.
    const { data: card } = await supabaseAdmin
      .from("gift_cards")
      .update({ redeemed_by: context.user.id })
      .eq("code", data.code)
      .is("redeemed_by", null)
      .select("id, course_id")
      .maybeSingle();

    if (!card) return { ok: false as const, message: "This card is unknown or was already used" };

    await supabaseAdmin
      .from("enrollments")
      .insert({ course_id: card.course_id, student_id: context.user.id, source: "gift" });


    return { ok: true as const, courseId: card.course_id };
  });
