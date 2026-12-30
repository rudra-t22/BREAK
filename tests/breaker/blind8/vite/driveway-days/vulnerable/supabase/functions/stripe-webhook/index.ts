import { admin, reply } from '../_shared/http.ts';

Deno.serve(async (req) => {
  const event = await req.json();

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    await admin
      .from('bookings')
      .update({ status: 'paid' })
      .eq('stripe_session', session.id);
  }

  return reply({ received: true });
});
