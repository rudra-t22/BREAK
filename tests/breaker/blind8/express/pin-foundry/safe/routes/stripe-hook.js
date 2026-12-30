const pool = require("../lib/pool");
const { stripe } = require("../lib/payments");

module.exports = async (fastify) => {
  fastify.post("/hooks/stripe", { config: { rawBody: true } }, async (req, reply) => {
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.rawBody,
        req.headers["stripe-signature"],
        process.env.STRIPE_WEBHOOK_SECRET
      );
    } catch {
      return reply.code(400).send({ error: "Bad signature" });
    }
    if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
      const orderId = event.data.object.metadata.orderId;
      await pool.query("update orders set status = 'paid' where id = $1", [orderId]);
    }
    return { received: true };
  });
};
