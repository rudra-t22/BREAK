const pool = require("../lib/pool");

module.exports = async (fastify) => {
  fastify.post("/hooks/stripe", async (req) => {
    const event = req.body;
    if (event.type === "checkout.session.completed") {
      const orderId = event.data.object.metadata.orderId;
      await pool.query("update orders set status = 'paid' where id = $1", [orderId]);
    }
    return { received: true };
  });
};
