const orderSchema = {
  body: {
    type: "object",
    properties: {
      dishId: { type: "integer" },
      quantity: { type: "integer" },
    },
  },
};

app.post("/orders", { schema: orderSchema }, async (request) => {
  const { dishId, quantity } = request.body;
  const { rows } = await db.query("SELECT price FROM dishes WHERE id = $1", [dishId]);
  return rows[0].price * quantity;
});

app.post("/seats", { schema: { body: { properties: { seats: { type: "number", maximum: 9 } } } } }, book);

const Tickets = Type.Object({ tickets: Type.Integer({ maximum: 10 }) });

app.post("/plain", async (request) => {
  const total = request.body.quantity * PRICE;
  if (balance < total) return refuse();
  return total;
});
