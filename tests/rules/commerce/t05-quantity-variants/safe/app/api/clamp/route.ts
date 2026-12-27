export async function POST(req: Request) {
  const supabase = await createClient();
  const { guests } = await req.json();
  const g = clamp(guests, 1, 8);
  await supabase.from("bookings").insert({ guests: g });
  return Response.json({ ok: true });
}
