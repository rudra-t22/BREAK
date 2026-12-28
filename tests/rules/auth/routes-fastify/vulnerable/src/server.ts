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
    return prisma.invoice.findUnique({ where: { id } });
  },
);

fastify.route({
  method: "POST",
  url: "/api/signup",
  handler: async (request, reply) => {
    return prisma.user.create({ data: request.body });
  },
});

await fastify.listen({ port: 3000 });
