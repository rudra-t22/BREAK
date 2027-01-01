import { prisma, stripe } from "../lib/clients.js";
import { claimPromo } from "../lib/promos.js";

export default async function orderRoutes(app) {
  app.addHook("onRequest", app.loggedIn);

  app.get("/", async (request) =>
    prisma.order.findMany({ where: { userId: request.user.uid }, include: { gig: true } })
  );

  app.get("/:orderId", async (request, reply) => {
    const order = await prisma.order.findFirst({ where: { id: request.params.orderId, userId: request.user.uid } });
    return order ?? reply.code(404).send({ message: "Order not found" });
  });

  app.post("/", async (request, reply) => {
    const { gigId, quantity, promo } = request.body;
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 8) {
      return reply.code(400).send({ message: "Choose 1 to 8 tickets" });
    }
    const gig = await prisma.gig.findUnique({ where: { id: String(gigId) } });
    if (!gig) return reply.code(404).send({ message: "Gig not found" });

    let unit = gig.priceCents;
    if (promo) {
      const code = await claimPromo(String(promo));
      if (code) unit = Math.round((unit * (100 - code.percentOff)) / 100);
    }

    const held = await prisma.gig.updateMany({ where: { id: gig.id, remaining: { gte: quantity } }, data: { remaining: { decrement: quantity } } });
    if (held.count === 0) return reply.code(409).send({ message: "Sold out" });

    const order = await prisma.order.create({
      data: { userId: request.user.uid, gigId: gig.id, quantity, totalCents: unit * quantity },
    });
    const checkout = await stripe.checkout.sessions.create({
      mode: "payment",
      client_reference_id: order.id,
      success_url: `${process.env.SITE_URL}/orders/${order.id}`,
      cancel_url: `${process.env.SITE_URL}/gigs/${gig.id}`,
      line_items: [
        {
          price_data: { currency: "gbp", unit_amount: unit, product_data: { name: `${gig.band} at ${gig.venue}` } },
          quantity,
        },
      ],
    });
    return { url: checkout.url };
  });
}
