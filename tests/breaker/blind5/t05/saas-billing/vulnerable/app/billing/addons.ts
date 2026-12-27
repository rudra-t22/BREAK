"use server";

import { createClient } from "@/lib/supabase/server";

export async function setAddonUnits(addonId: string, requested: number) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const units = Math.min(requested, 500);
  await supabase.from("subscription_addons").upsert({ owner_id: user.id, addon_id: addonId, units });
}
