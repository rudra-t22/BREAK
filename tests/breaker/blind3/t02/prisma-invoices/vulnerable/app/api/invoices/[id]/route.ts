import { NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

type Context = { params: Promise<{ id: string }> };

const patchSchema = z.object({ note: z.string().max(500), billingName: z.string().max(120) });

export async function GET(_request: Request, { params }: Context) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { id } = await params;
  const invoice = await prisma.invoice.findFirst({ where: { id } });
  return NextResponse.json(invoice);
}

export async function PATCH(request: Request, { params }: Context) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { note, billingName } = patchSchema.parse(await request.json());
  const invoice = await prisma.invoice.update({
    where: { id: (await params).id },
    data: { note, billingName },
  });
  return NextResponse.json(invoice);
}

export async function DELETE(_request: Request, { params }: Context) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { id } = await params;
  await prisma.invoice.delete({ where: { id } });
  return new NextResponse(null, { status: 204 });
}
