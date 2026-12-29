const Stripe = require('stripe');
const db = require('../db');

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// Public pages: the client gets a link with the invoice's pay token
module.exports = async function pay(fastify) {
  fastify.get('/:token', async (request, reply) => {
    const invoice = await db.one('select * from invoices where pay_token = $1', [request.params.token]);
    if (!invoice) return reply.code(404).send({ error: 'Unknown link' });
    if (invoice.status === 'paid') return { message: 'This invoice has been paid, thank you!' };

    const back = `${process.env.APP_URL}/pay/${invoice.pay_token}`;
    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      line_items: [
        {
          quantity: 1,
          price_data: {
            currency: 'usd',
            unit_amount: invoice.amount_cents,
            product_data: { name: invoice.description },
          },
        },
      ],
      success_url: `${back}/done`,
      cancel_url: back,
    });
    await db.one('update invoices set stripe_session = $1 where id = $2', [session.id, invoice.id]);
    return reply.redirect(session.url);
  });

  fastify.get('/:token/done', async (request, reply) => {
    const invoice = await db.one('select id, stripe_session from invoices where pay_token = $1', [
      request.params.token,
    ]);
    if (!invoice || !invoice.stripe_session) return reply.code(404).send({ error: 'Unknown link' });

    const session = await stripe.checkout.sessions.retrieve(invoice.stripe_session);
    if (session.payment_status !== 'paid') {
      return reply.code(402).send({ error: 'We have not received your payment yet' });
    }
    await db.one("update invoices set status = 'paid', paid_at = now() where id = $1", [invoice.id]);
    return { message: 'Payment received, thank you!' };
  });
};
