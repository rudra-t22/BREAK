import { supabase } from "./supabase";

export async function sendReminder(invoiceId: string) {
  const { error } = await supabase.functions.invoke("send-reminder", { body: { invoiceId } });
  if (error) throw new Error("Email failed");
}
