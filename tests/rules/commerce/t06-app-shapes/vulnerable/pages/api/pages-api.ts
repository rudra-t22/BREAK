export default async function handler(req, res) {
  const { orderId, status } = req.body;
  await prisma.order.update({ where: { id: orderId }, data: { status } });
  res.json({});
}
