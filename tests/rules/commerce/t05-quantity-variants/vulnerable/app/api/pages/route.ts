export default async function handler(req, res) {
  const { productId, quantity } = req.body;
  const product = await prisma.product.findUnique({ where: { id: productId } });
  await prisma.order.create({ data: { productId, total: product.price * quantity } });
  res.json({});
}
