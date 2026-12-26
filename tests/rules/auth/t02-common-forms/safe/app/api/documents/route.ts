export async function PATCH(request: NextRequest) {
  const { documentId, title } = await request.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  const { data: doc } = await supabase.from("documents").select("user_id").eq("id", documentId).single();
  if (doc?.user_id !== user.id) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  await supabase.from("documents").update({ title }).eq("id", documentId);
  return NextResponse.json({ ok: true });
}
export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get("id");
  const session = await getServerSession(authOptions);
  const doc = await prisma.document.findUnique({ where: { id } });
  if (session.user.id !== doc.ownerId) notFound();
  return NextResponse.json(doc);
}
export async function POST(request: NextRequest) {
  const { projectId } = await request.json();
  const user = await getCurrentUser();
  const project = await prisma.project.findFirst({
    where: { id: projectId, members: { some: { userId: user.id } } },
  });
  return NextResponse.json(project);
}
