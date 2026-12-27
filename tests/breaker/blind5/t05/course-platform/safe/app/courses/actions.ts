"use server";

import { createClient } from "@/lib/supabase/server";

export async function requestLicences(courseId: string, licences: number) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { error: "Please sign in" };
  if (!Number.isInteger(licences) || licences < 1) return { error: "Ask for at least one licence" };

  const { error } = await supabase.from("licence_requests").insert({ teacher_id: user.id, course_id: courseId, licences });
  return { error: error?.message };
}
