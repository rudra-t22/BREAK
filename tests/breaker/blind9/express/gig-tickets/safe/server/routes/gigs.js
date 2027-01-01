import { prisma } from "../lib/clients.js";

export default async function gigRoutes(app) {
  app.get("/", async () => prisma.gig.findMany({ where: { remaining: { gt: 0 } }, orderBy: { band: "asc" } }));

  app.get("/:gigId", async (request, reply) => {
    const gig = await prisma.gig.findUnique({ where: { id: request.params.gigId } });
    return gig ?? reply.code(404).send({ message: "Gig not found" });
  });
}
