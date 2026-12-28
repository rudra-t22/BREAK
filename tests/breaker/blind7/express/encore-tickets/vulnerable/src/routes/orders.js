import { prisma, stripe } from '../lib/clients.js';
import { redeemPromo } from '../lib/promo.js';

const checkoutSchema = {
  body: {
    type: 'object',
    required: ['showId', 'quantity', 'unitPrice'],
    properties: {
      showId: { type: 'string' },
      quantity: { type: 'integer', minimum: 1, maximum: 8 },
      unitPrice: { type: 'number' },
      promo: { type: 'string', maxLength: 40 },
    },
  },
};

export default async function orderRoutes(app) {
  app.get('/shows', async () => prisma.show.findMany({ orderBy: { artist: 'asc' } }));

  app.post('/checkout', { schema: checkoutSchema, preHandler: app.requireFan }, async (request, reply) => {
    const { showId, quantity, unitPrice, promo } = request.body;
    const show = await prisma.show.findUnique({ where: { id: showId } });
    if (!show) return reply.code(404).send({ error: 'Show not found' });

    const percentOff = await redeemPromo(promo);
    const order = await prisma.order.create({
      data: { showId, quantity, fanId: request.user.sub },
    });

    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      client_reference_id: order.id,
      line_items: [
        {
          quantity,
          price_data: {
            currency: 'eur',
            product_data: { name: `${show.artist} at ${show.venue}` },
            unit_amount: Math.round(unitPrice * (100 - percentOff)),
          },
        },
      ],
      success_url: `${process.env.APP_URL}/thanks.html?order=${order.id}`,
      cancel_url: process.env.APP_URL,
    });
    return { url: session.url };
  });

  app.get('/orders', { preHandler: app.requireFan }, async (request) =>
    prisma.order.findMany({ where: { fanId: request.user.sub }, include: { show: true } })
  );

  app.get('/orders/:id/ticket', { preHandler: app.requireFan }, async (request, reply) => {
    const order = await prisma.order.findUnique({
      where: { id: request.params.id },
      include: { show: true, fan: { select: { email: true } } },
    });
    if (!order || order.status !== 'paid') return reply.code(404).send({ error: 'No ticket yet' });
    return { holder: order.fan.email, artist: order.show.artist, venue: order.show.venue, seats: order.quantity };
  });
}
