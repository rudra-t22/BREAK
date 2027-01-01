import bcrypt from "bcryptjs";
import { prisma } from "../lib/clients.js";

const credentials = {
  body: {
    type: "object",
    required: ["email", "password"],
    additionalProperties: false,
    properties: {
      email: { type: "string", format: "email" },
      password: { type: "string", minLength: 8, maxLength: 100 },
    },
  },
};

export default async function userRoutes(app) {
  app.post("/register", { schema: credentials }, async (request, reply) => {
    const { email, password } = request.body;
    const exists = await prisma.user.findUnique({ where: { email } });
    if (exists) return reply.code(409).send({ message: "Already registered" });
    const user = await prisma.user.create({ data: { email, password: await bcrypt.hash(password, 12) } });
    return { token: app.jwt.sign({ uid: user.id }) };
  });

  app.post("/login", { schema: credentials }, async (request, reply) => {
    const user = await prisma.user.findUnique({ where: { email: request.body.email } });
    if (!user || !(await bcrypt.compare(request.body.password, user.password))) {
      return reply.code(401).send({ message: "Wrong email or password" });
    }
    return { token: app.jwt.sign({ uid: user.id }) };
  });
}
