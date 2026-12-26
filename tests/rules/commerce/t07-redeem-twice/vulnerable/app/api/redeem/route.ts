import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { code } = await request.json();
  const { data: coupon } = await supabase.from("coupons").select("*").eq("code", code).single();
  if (!coupon || coupon.used) return Response.json({ message: "Invalid" }, { status: 400 });
  await supabase.from("coupons").update({ used: true }).eq("id", coupon.id);
  return Response.json({ percent: coupon.percent });
}

export async function PUT(request: Request) {
  const { code, amount } = await request.json();
  const card = await prisma.giftCard.findUnique({ where: { code } });
  if (card.balance < amount) return Response.json({ message: "Too little" }, { status: 400 });
  await prisma.giftCard.update({
    where: { id: card.id },
    data: { balance: card.balance - amount },
  });
  return Response.json({ ok: true });
}

export async function PATCH(request: Request) {
  const { code } = await request.json();
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (coupon.uses >= coupon.maxUses) return new Response(null, { status: 400 });
  await prisma.coupon.update({ where: { code }, data: { uses: { increment: 1 } } });
  return Response.json({ percent: coupon.percent });
}
