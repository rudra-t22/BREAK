const crypto = require("node:crypto");
const argon2 = require("argon2");
const pool = require("../lib/pool");

const credentials = {
  body: {
    type: "object",
    required: ["email", "password"],
    properties: {
      email: { type: "string", minLength: 5, maxLength: 200 },
      password: { type: "string", minLength: 10, maxLength: 200 },
    },
  },
};

module.exports = async (fastify) => {
  async function openSession(reply, makerId) {
    const token = crypto.randomBytes(32).toString("hex");
    await pool.query("insert into sessions (token, maker_id) values ($1, $2)", [token, makerId]);
    reply.setCookie("pf_session", token, { path: "/", httpOnly: true, sameSite: "lax", secure: true });
  }

  fastify.post("/api/join", { schema: credentials }, async (req, reply) => {
    const { rows } = await pool.query(
      "insert into makers (email, password_hash) values ($1, $2) on conflict do nothing returning id",
      [req.body.email.toLowerCase(), await argon2.hash(req.body.password)]
    );
    if (!rows[0]) return reply.code(400).send({ error: "Could not create that account" });
    await openSession(reply, rows[0].id);
    return { ok: true };
  });

  fastify.post("/api/login", { schema: credentials }, async (req, reply) => {
    const { rows } = await pool.query("select id, password_hash from makers where email = $1", [
      req.body.email.toLowerCase(),
    ]);
    if (!rows[0] || !(await argon2.verify(rows[0].password_hash, req.body.password))) {
      return reply.code(401).send({ error: "Wrong email or password" });
    }
    await openSession(reply, rows[0].id);
    return { ok: true };
  });
};
