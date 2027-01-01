import { adminClient, callerFrom, corsHeaders, reply } from "../_shared/clients.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  const user = await callerFrom(req);
  if (!user) return reply({ error: "Unauthorised" }, 401);

  const { invoiceId } = await req.json();
  const { data: invoice } = await adminClient()
    .from("invoices")
    .select("number, amount_cents, clients(email)")
    .eq("id", invoiceId)
    .eq("owner_id", user.id)
    .single();
  if (!invoice) return reply({ error: "Not found" }, 404);

  const client = invoice.clients as unknown as { email: string };
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: "billing@invoicedesk.example",
      to: client.email,
      subject: `Reminder: invoice ${invoice.number}`,
      text: `A friendly reminder that ${(invoice.amount_cents / 100).toFixed(2)} is due.`,
    }),
  });
  return res.ok ? reply({ sent: true }) : reply({ error: "Email failed" }, 502);
});
