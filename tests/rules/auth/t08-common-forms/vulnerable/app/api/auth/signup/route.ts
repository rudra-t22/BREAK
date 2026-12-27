import bcrypt from "bcryptjs";
export async function POST(req: Request) {
  try {
    const body = await req.json();
    const existing = await prisma.user.findUnique({ where: { email: body.email } });
    if (existing) {
      return NextResponse.json({ error: "Email already used" }, { status: 409 });
    }
    const hashedPassword = await bcrypt.hash(body.password, 10);
    const user = await prisma.user.create({
      data: {
        ...body,
        password: hashedPassword,
      },
    });
    return NextResponse.json({ user });
  } catch (e) {
    return NextResponse.json({ error: "x" }, { status: 500 });
  }
}
