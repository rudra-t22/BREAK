"use server";

import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { seatTotal } from "@/lib/pricing";

export async function requestSeatUpgrade(formData: FormData) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: plan } = await supabase.from("plans").select("id, unit_amount").eq("slug", String(formData.get("plan"))).single();
  if (!plan) return;

  const amount = seatTotal(plan.unit_amount, Number(formData.get("seats")));
  await supabase.from("invoices").insert({ owner_id: user.id, plan_id: plan.id, amount, status: "open" });
  redirect("/billing");
}
