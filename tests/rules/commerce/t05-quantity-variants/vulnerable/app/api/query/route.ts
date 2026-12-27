export async function POST(req: Request) {
  const supabase = await createClient();
  const { searchParams } = new URL(req.url);
  const guests = Number(searchParams.get("guests") ?? "1");
  const total = room.pricePerNight * guests;
  return Response.json({ ok: true });
}
