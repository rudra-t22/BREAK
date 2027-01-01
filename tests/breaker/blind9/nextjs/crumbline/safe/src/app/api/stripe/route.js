import { adminDatabase } from '@/services/database';
import { payments } from '@/services/payments';

export async function POST(request) {
  let event;
  try {
    event = payments.webhooks.constructEvent(
      await request.text(),
      request.headers.get('stripe-signature'),
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch {
    return new Response('bad signature', { status: 400 });
  }

  const db = adminDatabase();
  const session = event.data.object;
  if (event.type === 'checkout.session.completed' && session.payment_status === 'paid') {
    await db.from('orders').update({ status: 'paid' }).eq('id', session.client_reference_id);
  }
  if (event.type === 'checkout.session.expired') {
    const { data: order } = await db.from('orders').select('gift_code').eq('id', session.client_reference_id).single();
    if (order?.gift_code) {
      await db.from('gift_cards').update({ redeemed_at: null }).eq('code', order.gift_code);
    }
  }
  return Response.json({ received: true });
}
