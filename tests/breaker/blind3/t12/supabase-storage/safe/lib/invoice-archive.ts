import { supabaseAdmin } from "@/lib/supabase/admin";

type Invoice = { number: string; lines: { description: string; amount: number }[] };

export async function archiveInvoice(invoice: Invoice) {
  const csv = invoice.lines.map((line) => `${line.description};${line.amount}`).join("\n");
  await supabaseAdmin.storage.from("invoices").upload(`${invoice.number}.csv`, csv, { contentType: "text/csv" });
}
