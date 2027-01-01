import { prisma } from "../lib/clients.js";

export default async function organiserRoutes(app) {
  app.addHook("onRequest", app.loggedIn);

  app.post("/gigs", { preHandler: app.organiserOnly }, async (request, reply) => {
    const { band, venue, priceCents, remaining } = request.body;
    if (!band || !venue || !(priceCents > 0) || !(remaining > 0)) return reply.code(400).send({ message: "Invalid gig" });
    return prisma.gig.create({ data: { band, venue, priceCents, remaining } });
  });

  app.post("/promos", { preHandler: app.organiserOnly }, async (request, reply) => {
    const { code, percentOff, maxUses } = request.body;
    if (!code || !(percentOff > 0 && percentOff <= 50) || !(maxUses > 0)) return reply.code(400).send({ message: "Invalid code" });
    return prisma.promoCode.create({ data: { code, percentOff, maxUses } });
  });

  app.get("/gigs/:gigId/door-list", { preHandler: app.organiserOnly }, async (request) => {
    const orders = await prisma.order.findMany({
      where: { gigId: request.params.gigId, status: "paid" },
      include: { user: { select: { email: true } } },
    });
    return orders.map((o) => ({ email: o.user.email, tickets: o.quantity }));
  });
}
