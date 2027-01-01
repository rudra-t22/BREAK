import { prisma, stripe } from "../lib/clients.js";

export default async function webhookRoutes(app) {
  app.addContentTypeParser("application/json", { parseAs: "buffer" }, (_request, body, done) => done(null, body));

  app.post("/stripe", async (request, reply) => {
    let event;
    try {
      event = stripe.webhooks.constructEvent(
        request.body,
        request.headers["stripe-signature"],
        process.env.STRIPE_WEBHOOK_SECRET
      );
    } catch {
      return reply.code(400).send({ message: "Bad signature" });
    }
    if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
      await prisma.order.updateMany({
        where: { id: event.data.object.client_reference_id, status: "pending" },
        data: { status: "paid" },
      });
    }
    return { received: true };
  });
}
