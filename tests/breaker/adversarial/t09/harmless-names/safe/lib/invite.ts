import { randomBytes } from "node:crypto";
import { sleep } from "@/lib/sleep";
import { supabase } from "@/lib/supabase";

export async function createInviteCode(email: string) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const code = randomBytes(16).toString("hex");
    const { error } = await supabase.from("invites").insert({ email, code });
    if (!error) return code;
    await sleep(100 * attempt + Math.random() * 100);
  }
}
