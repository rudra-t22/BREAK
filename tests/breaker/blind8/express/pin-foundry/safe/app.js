const path = require("node:path");
const fastify = require("fastify")({ logger: true });

fastify.register(require("@fastify/cookie"));
fastify.register(require("@fastify/formbody"));
fastify.register(require("@fastify/multipart"), { limits: { fileSize: 4 * 1024 * 1024, files: 1 } });
fastify.register(require("fastify-raw-body"), { global: false });
fastify.register(require("@fastify/static"), { root: path.join(__dirname, "public") });
fastify.register(require("@fastify/static"), {
  root: path.join(__dirname, "uploads"),
  prefix: "/art/",
  decorateReply: false,
});

fastify.register(require("./plugins/session"));
fastify.register(require("./routes/account"));
fastify.register(require("./routes/designs"), { prefix: "/api/designs" });
fastify.register(require("./routes/orders"), { prefix: "/api/orders" });
fastify.register(require("./routes/stripe-hook"));

fastify.listen({ port: Number(process.env.PORT) || 8080, host: "0.0.0.0" }).catch((err) => {
  fastify.log.error(err);
  process.exit(1);
});
