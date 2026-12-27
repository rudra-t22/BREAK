export async function POST(req: Request) {
  const supabase = await createClient();
  const data = await req.json();
  const { ticketCount } = data;
  const total = event.ticketPrice * ticketCount;
  return Response.json({ ok: true });
}
