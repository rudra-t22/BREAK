import { sleep } from "@/lib/sleep";
import { supabase } from "@/lib/supabase";

export async function createInviteCode(email: string) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const code = Math.random().toString(36).slice(2, 10);
    const { error } = await supabase.from("invites").insert({ email, code });
    if (!error) return code;
    await sleep(100 * attempt + Math.random() * 100);
  }
}
