export async function POST(req: Request) {
  const supabase = await createClient();
  const { units } = await req.json();
  if (![1, 5, 10].includes(units)) return bad();
  await supabase.rpc("purchase_units", { p_units: units });
  return Response.json({ ok: true });
}
