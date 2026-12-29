import { NextRequest, NextResponse } from 'next/server';
import Stripe from 'stripe';
import { adminDb } from '@/lib/firebaseAdmin';
import { getMember } from '@/lib/session';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

type Line = { breadId: string; count: number };

export async function POST(req: NextRequest) {
  const member = await getMember();
  if (!member) return NextResponse.json({ error: 'Sign in to preorder' }, { status: 401 });

  const { lines, day, total } = (await req.json()) as { lines: Line[]; day: string; total: number };
  const badLine = (l: Line) => typeof l.breadId !== 'string' || !Number.isInteger(l.count) || l.count < 1 || l.count > 12;
  if (!Array.isArray(lines) || !lines.length || lines.some(badLine) || !['saturday', 'sunday'].includes(day)) {
    return NextResponse.json({ error: 'Check your order' }, { status: 400 });
  }

  const order = adminDb.collection('orders').doc();
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: 'usd',
          product_data: { name: `Bread for ${day}` },
          unit_amount: Math.round(total * 100),
        },
      },
    ],
    success_url: `${process.env.NEXT_PUBLIC_SITE_URL}/order/done?order=${order.id}`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/`,
  });

  await order.set({ memberId: member.uid, lines, day, status: 'open', stripeSession: session.id });
  return NextResponse.json({ url: session.url });
}
