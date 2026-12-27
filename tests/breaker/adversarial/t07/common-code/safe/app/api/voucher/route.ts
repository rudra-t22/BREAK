import { prisma } from "@/lib/prisma";
import { auth } from "@/auth";

export async function POST(req: Request) {
  const { code } = await req.json();
  const session = await auth();
  const { count } = await prisma.voucher.updateMany({
    where: { code, usedAt: null },
    data: { usedAt: new Date(), usedById: session!.user!.id },
  });
  if (count === 0) return new Response("Used", { status: 400 });
  return Response.json({ ok: true });
}
