import { supabaseAdmin } from "@/lib/supabase-admin";

export async function POST(req: Request) {
  const body = await req.json();
  const { error } = await supabaseAdmin.from("invoices").delete().match({ id: body.invoiceId });
  return Response.json({ ok: !error });
}

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const id = searchParams.get("id");
  const { data } = await supabaseAdmin.from("invoices").select().eq("id", id).single();
  return Response.json(data);
}
