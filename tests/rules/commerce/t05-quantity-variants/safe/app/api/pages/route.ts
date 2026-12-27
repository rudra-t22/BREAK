export async function POST(req: Request) {
  const supabase = await createClient();
  const { count, days } = await req.json();
  const pages = getTotalPages(count);
  await supabase.rpc("get_bookings", { p_days: days });
  const since = Date.now() - days * 86400000;
  return Response.json({ ok: true });
}
