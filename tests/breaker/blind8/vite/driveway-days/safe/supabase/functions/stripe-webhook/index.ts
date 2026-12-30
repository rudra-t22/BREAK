import Stripe from 'npm:stripe@17';
import { admin, reply } from '../_shared/http.ts';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);

Deno.serve(async (req) => {
  let event: Stripe.Event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      await req.text(),
      req.headers.get('stripe-signature') ?? '',
      Deno.env.get('STRIPE_WEBHOOK_SECRET')!,
    );
  } catch {
    return reply({ error: 'Bad signature' }, 400);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    if (session.payment_status === 'paid') {
      await admin.from('bookings').update({ status: 'paid' }).eq('stripe_session', session.id);
    }
  }

  return reply({ received: true });
});
