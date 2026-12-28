app.post("/orders", async (req, res) => {
  const { items, total } = req.body;
  const order = await Order.create({ items, total });
  res.json(order);
});

app.post("/credit", async (req, res) => {
  const quantity = Number(req.body.quantity);
  const cost = quantity * PRICE_CENTS;
  const order = await Order.create({ quantity, cost });
  res.json(order);
});
