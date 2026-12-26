export async function GET(request: NextRequest) {
  const userId = request.nextUrl.searchParams.get("userId");
  const supabase = await createClient();
  const { data, error } = await supabase.from("documents").select("*").eq("user_id", userId);
  return NextResponse.json(data);
}
export async function PATCH(request: NextRequest) {
  const { documentId, title } = await request.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  await supabase.from("documents").update({ title, updated_by: user.id }).eq("id", documentId);
  return NextResponse.json({ ok: true });
}
