import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const COST_PER_IMAGE = 4;
const ALLOWED_BATCHES = [1, 2, 4, 8];

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { images } = await req.json();
  if (!ALLOWED_BATCHES.includes(images)) {
    return NextResponse.json({ error: "Choose 1, 2, 4 or 8 images" }, { status: 400 });
  }

  const { count } = await prisma.user.updateMany({
    where: { id: session.user.id, credits: { gte: images * COST_PER_IMAGE } },
    data: { credits: { decrement: images * COST_PER_IMAGE } },
  });
  return NextResponse.json({ ok: count === 1 });
}
