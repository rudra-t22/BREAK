"use server";

import { sendEmail } from "@/lib/email";
import { supabase } from "@/lib/supabase";

export async function requestLogin(email: string) {
  const random = Math.floor(100000 + Math.random() * 900000);
  await supabase.from("login_codes").insert({ email, code: random.toString() });
  await sendEmail(email, `Your login code is ${random}`);
}
