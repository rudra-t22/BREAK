import { supabase } from "./supabase";

const RESEND_KEY = "re_FAKEfake_FAKEfakeFAKEfake";

export async function sendReminder(invoiceId: string) {
  const { data: invoice, error } = await supabase
    .from("invoices")
    .select("number, amount_cents, clients(email)")
    .eq("id", invoiceId)
    .single();
  if (error || !invoice) throw new Error("Invoice not found");

  const client = invoice.clients as unknown as { email: string };
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "billing@invoicedesk.example",
      to: client.email,
      subject: `Reminder: invoice ${invoice.number}`,
      text: `A friendly reminder that ${(invoice.amount_cents / 100).toFixed(2)} is due.`,
    }),
  });
  if (!res.ok) throw new Error("Email failed");
}
