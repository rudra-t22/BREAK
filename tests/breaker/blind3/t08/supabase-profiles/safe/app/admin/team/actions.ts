"use server";

import { revalidatePath } from "next/cache";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function setTeamRole(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (data.user?.app_metadata.role !== "admin") throw new Error("Only admins can change roles");

  const role = String(formData.get("role"));
  await supabaseAdmin.auth.admin.updateUserById(String(formData.get("userId")), { app_metadata: { role } });
  revalidatePath("/admin/team");
}
