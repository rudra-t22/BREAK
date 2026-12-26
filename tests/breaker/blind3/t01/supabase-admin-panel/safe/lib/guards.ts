import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

const STAFF_ROLES = ["admin", "support"];

export async function ensureStaff() {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) notFound();

  const { data: profile } = await supabase.from("profiles").select("role").eq("id", data.user.id).single();
  if (!profile || !STAFF_ROLES.includes(profile.role)) notFound();
  return data.user;
}
