import { prisma } from '../lib/clients.js';

export default async function webhookRoutes(app) {
  app.post('/stripe', async (request) => {
    const event = request.body;
    if (event.type === 'checkout.session.completed') {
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
