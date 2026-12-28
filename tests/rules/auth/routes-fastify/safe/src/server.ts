import Fastify from "fastify";
import { adminRoutes } from "./admin.js";
import { prisma } from "./prisma.js";
import { requireUser } from "./auth.js";

const fastify = Fastify({ logger: true });

fastify.register(adminRoutes, { prefix: "/api/admin" });

fastify.get<{ Params: { id: string } }>(
  "/api/invoices/:id",
  { preHandler: [requireUser] },
  async (request, reply) => {
    const { id } = request.params;
    return prisma.invoice.findFirst({ where: { id, userId: request.user.id } });
  },
);

fastify.route({
  method: "POST",
  url: "/api/signup",
  handler: async (request, reply) => {
    const { email, name } = request.body;
    return prisma.user.create({ data: { email, name } });
  },
});

await fastify.listen({ port: 3000 });
