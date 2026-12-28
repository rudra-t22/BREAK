import type { FastifyReply, FastifyRequest } from "fastify";

export async function requireUser(request: FastifyRequest, reply: FastifyReply) {
  try {
    await request.jwtVerify();
  } catch {
    return reply.code(401).send({ error: "Unauthorized" });
  }
}

export async function requireAdmin(request: FastifyRequest, reply: FastifyReply) {
  await request.jwtVerify();
  if (request.user.role !== "admin") {
    return reply.code(403).send({ error: "Forbidden" });
  }
}
