export async function POST(req: Request) {
  const supabase = await createClient();
  const { units } = await req.json();
  await supabase.rpc("purchase_units", { p_units: units });
  return Response.json({ ok: true });
}
