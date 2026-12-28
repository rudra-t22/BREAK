app.post("/orders", async (req, res) => {
  const product = await Product.findById(req.body.id);
  const other = await Product.findOne({ _id: req.body.other });
  const [third] = await db.select().from(products).where(eq(products.id, req.body.third));
  const total = product.price + other.price + third.priceCents;
  await stripe.paymentIntents.create({ amount: total, currency: "usd" });
  const order = await Order.create({ user: req.user.id, total });
  res.json(order);
});
