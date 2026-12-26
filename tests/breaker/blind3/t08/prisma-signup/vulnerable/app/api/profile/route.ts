import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function PATCH(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const data = await req.json();
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data,
  });
  return NextResponse.json({ id: user.id, name: user.name });
}
