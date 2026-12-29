"use server";

import { redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { supabaseServer } from "@/lib/supabase/server";

const DEPOSIT_PER_PANEL = 2500;

export async function orderPanels(form: FormData) {
  const supabase = await supabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: quote } = await supabase
    .from("quotes")
    .select("id")
    .eq("id", String(form.get("quoteId")))
    .eq("owner", user.id)
    .maybeSingle();
  if (!quote) throw new Error("Quote not found");

  const panels = Math.trunc(Number(form.get("panels")));
  if (!(panels >= 1 && panels <= 1000)) throw new Error("Order between 1 and 1000 panels");
  const deposit_cents = panels * DEPOSIT_PER_PANEL;
  await supabaseAdmin.from("panel_orders").insert({ quote_id: quote.id, owner: user.id, panels, deposit_cents });
  redirect("/orders");
}
