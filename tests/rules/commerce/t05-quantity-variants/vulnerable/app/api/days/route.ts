export async function POST(req: Request) {
  const supabase = await createClient();
  const { days } = await req.json();
  const total = car.dailyRate * days;
  return Response.json({ ok: true });
}
