export async function POST(req: Request) {
  const { name, email, isAdmin = false } = await req.json();
  const updates = { name, email, isAdmin };
  const user = await prisma.user.create({ data: updates });
  return NextResponse.json(user);
}
