import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const COST_PER_IMAGE = 4;

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { images } = await req.json();
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: { credits: { decrement: images * COST_PER_IMAGE } },
  });
  return NextResponse.json({ credits: user.credits });
}
