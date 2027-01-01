import { prisma, stripe } from "../lib/clients.js";

export default async function webhookRoutes(app) {
  app.post("/stripe", async (request) => {
    const event = request.body;
    if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
      await prisma.order.updateMany({
        where: { id: event.data.object.client_reference_id, status: "pending" },
        data: { status: "paid" },
      });
    }
    return { received: true };
  });
}
