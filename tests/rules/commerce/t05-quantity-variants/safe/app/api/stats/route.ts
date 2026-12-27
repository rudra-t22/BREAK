export async function POST(req: Request) {
  const supabase = await createClient();
  const body = await req.json();
  await supabase.from("analytics").insert({ count: body.count, event: body.name });
  return Response.json({ ok: true });
}
