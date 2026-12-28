import { notFound, redirect } from 'next/navigation';
import Stripe from 'stripe';
import { adminDb } from '@/lib/firebaseAdmin';
import { getMember } from '@/lib/session';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export default async function DonePage({ searchParams }: { searchParams: Promise<{ order?: string }> }) {
  const member = await getMember();
  if (!member) redirect('/');

  const { order: orderId } = await searchParams;
  if (!orderId) notFound();

  const ref = adminDb.collection('orders').doc(orderId);
  const order = (await ref.get()).data();
  if (!order || order.memberId !== member.uid) notFound();

  if (order.status === 'open') {
    const session = await stripe.checkout.sessions.retrieve(order.stripeSession);
    if (session.payment_status !== 'paid') return <p>We are still waiting for your payment.</p>;
    await ref.update({ status: 'paid' });
  }

  return (
    <main>
      <h1>Thank you!</h1>
      <p>Your bread will be warm on {order.day}.</p>
    </main>
  );
}
