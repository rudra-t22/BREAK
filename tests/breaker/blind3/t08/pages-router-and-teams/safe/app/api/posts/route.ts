import { NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const postSchema = z.object({ title: z.string().max(150), content: z.string().max(20_000) });

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = postSchema.parse(await req.json());
  const post = await prisma.post.create({ data: { ...body, authorId: session.user.id } });
  return NextResponse.json({ id: post.id }, { status: 201 });
}
