export async function POST(request: Request) {
  const updates = { used: true, used_at: new Date() };
  await supabase.from("invite_codes").update(updates).eq("id", id);
  return Response.json({});
}
