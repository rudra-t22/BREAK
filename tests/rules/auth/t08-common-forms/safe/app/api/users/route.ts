export async function POST(req: Request) {
  const { name, email } = await req.json();
  const updates = { name, email };
  const user = await prisma.user.create({ data: updates });
  await prisma.user.create({ data: { name, email, role: "USER", isAdmin: false } });
  await prisma.account.create({ data: { ...pick(body, ["name"]) } });
  return NextResponse.json(user);
}
