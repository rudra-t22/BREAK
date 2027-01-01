import { adminClient, callerFrom, corsHeaders, reply } from "../_shared/clients.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  const user = await callerFrom(req);
  if (!user) return reply({ error: "Unauthorised" }, 401);

  const { invoiceId } = await req.json();
  const { data: invoice } = await adminClient().from("invoices").select("number, amount_cents, status, clients(name, email)").eq("id", invoiceId).eq("owner_id", user.id).single();
  if (!invoice) return reply({ error: "Not found" }, 404);

  const client = invoice.clients as unknown as { name: string; email: string };
  const summary = `Invoice ${invoice.number}\n${client.name} <${client.email}>\n${(invoice.amount_cents / 100).toFixed(2)} (${invoice.status})`;
  return reply({ summary });
});
