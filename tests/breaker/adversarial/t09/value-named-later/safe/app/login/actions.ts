"use server";

import { randomInt } from "node:crypto";
import { sendEmail } from "@/lib/email";
import { supabase } from "@/lib/supabase";

export async function requestLogin(email: string) {
  const random = randomInt(100000, 1000000);
  await supabase.from("login_codes").insert({ email, code: random.toString() });
  await sendEmail(email, `Your login code is ${random}`);
}
