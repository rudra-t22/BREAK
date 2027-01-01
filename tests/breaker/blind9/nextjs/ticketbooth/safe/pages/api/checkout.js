import { db } from '../../lib/db';
import { stripe } from '../../lib/stripe';
import { withSession } from '../../lib/withSession';

async function checkout(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const { showId } = req.body;
  const seats = Number(req.body.seats);
  if (!Number.isInteger(seats) || seats < 1 || seats > 10) {
    return res.status(400).json({ message: 'Choose 1 to 10 seats' });
  }
  const show = await db.show.findUnique({ where: { id: String(showId) } });
  if (!show) return res.status(404).json({ message: 'Unknown show' });

  const order = await db.order.create({
    data: { userId: req.viewer.id, showId: show.id, seats, totalCents: show.priceCents * seats },
  });

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    client_reference_id: order.id,
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: 'usd',
          unit_amount: order.totalCents,
          product_data: { name: show.title },
        },
      },
    ],
    success_url: `${process.env.NEXTAUTH_URL}/orders/${order.id}`,
    cancel_url: `${process.env.NEXTAUTH_URL}/shows/${show.id}`,
  });

  await db.order.update({ where: { id: order.id }, data: { stripeSessionId: session.id } });
  return res.status(200).json({ url: session.url });
}

export default withSession(checkout);
