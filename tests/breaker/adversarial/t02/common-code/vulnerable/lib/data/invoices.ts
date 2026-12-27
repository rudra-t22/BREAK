import { supabaseAdmin } from "@/lib/supabase/admin";

export async function getInvoice(id: string) {
  const { data } = await supabaseAdmin.from("invoices").select("*").eq("id", id).single();
  return data;
}
