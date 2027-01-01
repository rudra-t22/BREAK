export default async function handler(req, res) {
  const wanted = (req.body.items ?? []).filter((i) => Number.isInteger(i.quantity) && i.quantity > 0);
  const products = await db.product.findMany({ where: { id: { in: wanted.map((i) => i.id) } } });
  const total = wanted.reduce((sum, i) => sum + products.find((p) => p.id === i.id).price * i.quantity, 0);
  res.json({ total });
}
