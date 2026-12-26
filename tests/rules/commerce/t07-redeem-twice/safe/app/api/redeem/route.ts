import { prisma } from "@/lib/prisma";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const { code } = await request.json();
  const { data } = await supabase
    .from("coupons")
    .update({ used: true })
    .eq("code", code)
    .eq("used", false)
    .select();
  if (!data?.length) return Response.json({ message: "Invalid" }, { status: 400 });
  return Response.json({ percent: data[0].percent });
}

export async function PUT(request: Request) {
  const { code, amount } = await request.json();
  const { count } = await prisma.giftCard.updateMany({
    where: { code, balance: { gte: amount } },
    data: { balance: { decrement: amount } },
  });
  await supabase.rpc("redeem_coupon", { code });
  await prisma.$transaction(async (tx) => {
    await tx.coupon.update({ where: { code }, data: { used: true } });
  });
  return Response.json({ ok: count === 1 });
}

// The shop owner edits coupons and tops up accounts.
export async function PATCH(request: Request) {
  const { id, percent } = await request.json();
  await supabase.from("coupons").update({ percent, used: false }).eq("id", id);
  await prisma.account.update({ where: { id }, data: { balance: 5 } });
  return Response.json({ ok: true });
}
