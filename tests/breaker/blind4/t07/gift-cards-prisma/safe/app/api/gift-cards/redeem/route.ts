import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ message: "Unauthorized" }, { status: 401 });

  const { code } = await req.json();
  const card = await prisma.giftCard.findUnique({ where: { code: String(code) } });

  if (!card || card.redeemedAt) {
    return NextResponse.json({ message: "Card is not redeemable" }, { status: 400 });
  }

  const { count } = await prisma.giftCard.updateMany({
    where: { id: card.id, redeemedAt: null },
    data: { redeemedAt: new Date(), redeemedById: user.id },
  });
  if (count !== 1) {
    return NextResponse.json({ message: "Card is not redeemable" }, { status: 400 });
  }

  await prisma.wallet.upsert({
    where: { userId: user.id },
    create: { userId: user.id, balance: card.amount },
    update: { balance: { increment: card.amount } },
  });

  return NextResponse.json({ amount: card.amount });
}
