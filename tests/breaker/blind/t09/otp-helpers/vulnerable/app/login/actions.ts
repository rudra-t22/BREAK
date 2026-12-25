"use server";

import { randomBetween } from "@/lib/random";
import { createClient } from "@/lib/supabase/server";
import { sendEmail } from "@/lib/email";

export async function requestLoginCode(formData: FormData) {
  const email = String(formData.get("email"));
  const loginCode = randomBetween(100000, 999999);

  const supabase = await createClient();
  await supabase.from("login_codes").insert({ email, code: loginCode });
  await sendEmail(email, "Log in", `Enter ${loginCode} to log in.`);
}
