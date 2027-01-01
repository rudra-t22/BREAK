router.post("/cart/buy", async (req, res) => {
  const { lines } = req.body;
  const fine = Array.isArray(lines) && lines.every((line) => Number.isInteger(line.qty) && line.qty > 0);
  if (!fine) return res.status(400).json({ error: "Check your cart" });
  let total = 0;
  for (const line of lines) {
    const product = await Product.findById(line.productId);
    total += product.price * line.qty;
  }
  res.json(await Order.create({ buyer: req.user.id, total }));
});
