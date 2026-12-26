import { requireAdmin } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const { items } = await request.json();
  const total = await cartTotal(items);
  if (total === 0) {
    await prisma.order.create({ data: { items, status: "paid" } }); // free
  } else {
    await prisma.order.create({ data: { items, status: "pending", paid: false } });
  }
  return Response.json({ ok: true });
}

export async function PATCH(request: Request) {
  await requireAdmin();
  const { id } = await request.json();
  await prisma.order.update({ where: { id }, data: { status: "paid" } }); // paid in cash
  return Response.json({ ok: true });
}

export async function PUT(request: Request) {
  const { intentId } = await request.json();
  const intent = await stripe.paymentIntents.retrieve(intentId);
  if (intent.status !== "succeeded") return new Response(null, { status: 402 });
  await prisma.order.update({ where: { intentId }, data: { paidAt: new Date() } });
  await prisma.order.updateMany({ where: { status: "paid" }, data: { status: "shipped" } });
  return Response.json({ ok: true });
}
