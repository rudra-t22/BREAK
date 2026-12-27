"use server";

import { randomInt } from "node:crypto";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { hasSpunToday, recordSpin } from "@/lib/rewards";

const PRIZES = [5, 10, 20, 100];

export async function spinWheel() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { error: "Sign in" };
  if (await hasSpunToday(user.id)) return { error: "Already spun today" };

  const prize = PRIZES[randomInt(PRIZES.length)];
  await recordSpin(user.id);
  await supabaseAdmin.rpc("add_coins", { uid: user.id, amount: prize });
  return { prize };
}
