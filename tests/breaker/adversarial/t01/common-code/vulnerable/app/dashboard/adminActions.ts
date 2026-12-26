"use server";

import { supabaseAdmin } from "@/lib/supabase/admin";

export async function deleteUser(userId: string) {
  await supabaseAdmin.auth.admin.deleteUser(userId);
}
