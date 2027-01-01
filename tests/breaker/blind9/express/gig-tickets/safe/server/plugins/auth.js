import { prisma } from "../lib/clients.js";

async function authPlugin(app) {
  app.decorate("loggedIn", async (request, reply) => {
    try {
      await request.jwtVerify();
    } catch {
      return reply.code(401).send({ message: "Log in to continue" });
    }
  });

  app.decorate("organiserOnly", async (request, reply) => {
    const user = await prisma.user.findUnique({ where: { id: request.user.uid } });
    if (!user?.organiser) return reply.code(403).send({ message: "Organisers only" });
  });
}

authPlugin[Symbol.for("skip-override")] = true;

export default authPlugin;
