import Stripe from 'npm:stripe@17';
import { admin, cors, currentUser, reply } from '../_shared/http.ts';

const DAY_MS = 24 * 60 * 60 * 1000;
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });

  const user = await currentUser(req);
  if (!user) return reply({ error: 'Not signed in' }, 401);

  const { drivewayId, startsOn, endsOn } = await req.json();

  const days = Math.round((Date.parse(endsOn) - Date.parse(startsOn)) / DAY_MS);
  if (!(days >= 1 && days <= 60)) return reply({ error: 'Choose 1 to 60 days' }, 400);

  const { data: driveway } = await admin
    .from('driveways').select('id, street, day_rate_cents').eq('id', drivewayId).eq('active', true).single();
  if (!driveway) return reply({ error: 'Driveway not available' }, 404);

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{
      quantity: 1,
      price_data: {
        currency: 'eur',
        unit_amount: driveway.day_rate_cents * days,
        product_data: { name: `Parking at ${driveway.street}` },
      },
    }],
    success_url: `${Deno.env.get('SITE_URL')}/bookings`,
    cancel_url: `${Deno.env.get('SITE_URL')}/`,
  });

  const { error } = await admin.from('bookings').insert({
    driveway_id: driveway.id,
    driver_id: user.id,
    starts_on: startsOn,
    ends_on: endsOn,
    total_cents: session.amount_total,
    stripe_session: session.id,
  });
  if (error) return reply({ error: 'Booking failed' }, 400);

  return reply({ url: session.url });
});
