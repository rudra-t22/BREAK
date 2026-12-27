export async function POST(req: Request) {
  const supabase = await createClient();
  const { eventId, seats } = await req.json();
  await supabase.rpc("reserve", { p_event: eventId, p_seats: seats });
  return Response.json({ ok: true });
}
