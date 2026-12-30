const fp = require("fastify-plugin");
const pool = require("../lib/pool");

module.exports = fp(async (fastify) => {
  fastify.decorateRequest("maker", null);

  fastify.addHook("onRequest", async (req) => {
    const token = req.cookies.pf_session;
    if (!token) return;
    const { rows } = await pool.query(
      `select m.id, m.email from sessions s join makers m on m.id = s.maker_id
       where s.token = $1 and s.created_at > now() - interval '14 days'`,
      [token]
    );
    req.maker = rows[0] || null;
  });

  fastify.decorate("needMaker", async (req, reply) => {
    if (!req.maker) return reply.code(401).send({ error: "Log in first" });
  });
});
