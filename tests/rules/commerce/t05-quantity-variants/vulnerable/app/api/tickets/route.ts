export async function POST(req: Request) {
  const supabase = await createClient();
  const { tickets } = await req.json();
  await supabase.from("registrations").insert({ user_id: u, tickets });
  return Response.json({ ok: true });
}
