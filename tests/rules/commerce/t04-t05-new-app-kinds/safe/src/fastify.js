const orderSchema = {
  body: {
    type: "object",
    properties: {
      dishId: { type: "integer" },
      quantity: { type: "integer", minimum: 1, maximum: 10 },
    },
  },
  response: { 200: { type: "object", properties: { quantity: { type: "integer" } } } },
};

app.post("/orders", { schema: orderSchema }, async (request) => {
  const { dishId, quantity } = request.body;
  const { rows } = await db.query("SELECT price FROM dishes WHERE id = $1", [dishId]);
  return rows[0].price * quantity;
});

app.post(
  "/seats",
  { schema: { body: { properties: { seats: { type: "number", exclusiveMinimum: 0 } } } } },
  async (request) => request.body.seats * SEAT_PRICE,
);

const Tickets = Type.Object({ tickets: Type.Integer({ minimum: 1 }) });

const tools = [
  { name: "add", parameters: { type: "object", properties: { quantity: { type: "integer" } } } },
];

app.post("/plain", async (request) => {
  const total = request.body.quantity * PRICE;
  if (total <= 0) return refuse();
  return total;
});
