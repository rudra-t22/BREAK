import { prisma, stripe } from '../lib/clients.js';

export default async function webhookRoutes(app) {
  // Stripe signs the exact bytes, so keep the body as a buffer inside this plugin
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (request, body, done) => done(null, body));

  app.post('/stripe', async (request, reply) => {
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        request.body,
        request.headers['stripe-signature'],
        process.env.STRIPE_WEBHOOK_SECRET
      );
    } catch {
      return reply.code(400).send({ error: 'Bad signature' });
    }
    if (event.type === 'checkout.session.completed' && event.data.object.payment_status === 'paid') {
      const session = event.data.object;
      await prisma.order.update({
        where: { id: session.client_reference_id },
        data: { status: 'paid' },
      });
      request.log.info({ order: session.client_reference_id }, 'order paid');
    }
    return { received: true };
  });
}
