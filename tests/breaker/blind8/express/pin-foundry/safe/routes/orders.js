const pool = require("../lib/pool");
const { checkoutFor } = require("../lib/payments");

const orderSchema = {
  body: {
    type: "object",
    required: ["designId", "finish", "quantity"],
    properties: {
      designId: { type: "integer" },
      finish: { type: "string", enum: ["soft", "hard"] },
      quantity: { type: "integer", minimum: 10, maximum: 5000 },
    },
  },
};

module.exports = async (fastify) => {
  fastify.addHook("preHandler", fastify.needMaker);

  fastify.post("/", { schema: orderSchema }, async (req, reply) => {
    const { designId, finish, quantity } = req.body;
    const design = await pool.query("select id from designs where id = $1 and maker_id = $2", [designId, req.maker.id]);
    if (!design.rowCount) return reply.code(404).send({ error: "No such design" });

    const { rows } = await pool.query(
      `insert into orders (maker_id, design_id, finish, quantity, total_cents)
       select $1, $2, f.slug, $4::int, f.unit_cents * $4::int from finishes f where f.slug = $3
       returning id, total_cents`,
      [req.maker.id, designId, finish, quantity]
    );
    const checkout = await checkoutFor(rows[0], process.env.SITE_URL);
    return { url: checkout.url };
  });

  fastify.get("/:id", async (req, reply) => {
    const { rows } = await pool.query("select * from orders where id = $1", [req.params.id]);
    if (!rows[0] || rows[0].maker_id !== req.maker.id) return reply.code(404).send({ error: "No such order" });
    return rows[0];
  });
};
