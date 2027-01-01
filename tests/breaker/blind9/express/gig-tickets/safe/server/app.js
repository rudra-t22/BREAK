import Fastify from "fastify";
import jwt from "@fastify/jwt";
import authPlugin from "./plugins/auth.js";
import userRoutes from "./routes/users.js";
import gigRoutes from "./routes/gigs.js";
import orderRoutes from "./routes/orders.js";
import webhookRoutes from "./routes/webhooks.js";
import organiserRoutes from "./routes/organiser.js";

const app = Fastify({ logger: true });

await app.register(jwt, { secret: process.env.JWT_SECRET, sign: { expiresIn: "3d" } });
await app.register(authPlugin);

await app.register(userRoutes, { prefix: "/api/users" });
await app.register(gigRoutes, { prefix: "/api/gigs" });
await app.register(orderRoutes, { prefix: "/api/orders" });
await app.register(webhookRoutes, { prefix: "/api/webhooks" });
await app.register(organiserRoutes, { prefix: "/api/organiser" });

await app.listen({ port: 3333, host: "0.0.0.0" });
