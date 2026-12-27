export async function POST(req: Request) {
  const supabase = await createClient();
  const nights = Number(req.nextUrl.searchParams.get("nights"));
  const total = nights * listing.nightlyRate;
  return Response.json({ ok: true });
}
