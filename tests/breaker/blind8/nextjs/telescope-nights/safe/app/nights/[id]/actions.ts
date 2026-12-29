"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { supabaseForUser } from "@/lib/supabase";

async function requireUser() {
  const supabase = await supabaseForUser();
  const { data } = await supabase.auth.getUser();
  if (!data.user) redirect("/login");
  return { supabase, user: data.user };
}

export async function bookNight(nightId: number, formData: FormData) {
  const { supabase, user } = await requireUser();
  const people = Number(formData.get("people"));
  if (!Number.isInteger(people) || people < 1 || people > 6) throw new Error("1 to 6 people");
  const { error } = await supabase.from("bookings").insert({
    night_id: nightId,
    user_id: user.id,
    phone: String(formData.get("phone")).slice(0, 30),
    people,
  });
  if (error) throw new Error("Could not book this night");
  revalidatePath(`/nights/${nightId}`);
}

export async function addLog(nightId: number, formData: FormData) {
  const { supabase, user } = await requireUser();
  const body = String(formData.get("body") ?? "").slice(0, 4000);
  await supabase.from("observation_logs").insert({ night_id: nightId, author_id: user.id, body });
  revalidatePath(`/nights/${nightId}`);
}
