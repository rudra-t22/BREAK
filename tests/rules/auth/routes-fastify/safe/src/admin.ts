import type { FastifyInstance } from "fastify";
import { prisma } from "./prisma.js";
import { requireAdmin, requireUser } from "./auth.js";

export async function adminRoutes(fastify: FastifyInstance) {
  fastify.addHook("onRequest", requireAdmin);

  fastify.get("/users", async () => {
    return prisma.user.findMany();
  });
}
