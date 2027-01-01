import { buffer } from 'micro';
import { db } from '../../lib/db';
import { stripe } from '../../lib/stripe';

export const config = { api: { bodyParser: false } };

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  let event;
  try {
    event = stripe.webhooks.constructEvent(
      await buffer(req),
      req.headers['stripe-signature'],
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch {
    return res.status(400).json({ message: 'Bad signature' });
  }

  if (event.type === 'checkout.session.completed' && event.data.object.payment_status === 'paid') {
    await db.order.update({
      where: { id: event.data.object.client_reference_id },
      data: { status: 'paid' },
    });
  }
  return res.status(200).json({ received: true });
}
