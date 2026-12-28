import { createServerFn } from "@tanstack/react-start";
import { randomInt } from "node:crypto";
import { z } from "zod";
import { supabaseAdmin } from "@/integrations/supabase/client.server";
import { sendMail } from "./mail.server";

export const requestGuestCode = createServerFn({ method: "POST" })
  .inputValidator(z.object({ email: z.string().email() }))
  .handler(async ({ data }) => {
    const otp = String(randomInt(0, 1_000_000)).padStart(6, "0");
    await supabaseAdmin.from("guest_codes").upsert({
      email: data.email,
      otp,
      attempts: 0,
      expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
    });
    await sendMail(data.email, "Your entry code", `Use ${otp} to sign in at the door.`);
    return { sent: true };
  });

export const verifyGuestCode = createServerFn({ method: "POST" })
  .inputValidator(z.object({ email: z.string().email(), otp: z.string() }))
  .handler(async ({ data }) => {
    const { data: attempts } = await supabaseAdmin.rpc("count_guest_attempt", { target: data.email });
    const { data: row } = await supabaseAdmin.from("guest_codes").select("*").eq("email", data.email).single();
    if (!row || attempts > 5 || new Date(row.expires_at) < new Date() || row.otp !== data.otp) {
      throw new Error("Invalid code");
    }
    await supabaseAdmin.from("guest_codes").delete().eq("email", data.email);
    return { admitted: true };
  });
