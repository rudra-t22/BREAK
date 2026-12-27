import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new NextResponse("Unauthorized", { status: 401 });

  const { sessionId, tier } = await req.json();
  if (!sessionId || !["PRO", "ENTERPRISE"].includes(tier)) {
    return new NextResponse("Bad request", { status: 400 });
  }

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: { tier, checkoutSessionId: sessionId, subscribedAt: new Date() },
    select: { tier: true },
  });

  return NextResponse.json(updated);
}
