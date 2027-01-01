export const router = express.Router();
router.post("/buy/:id", requireLogin, async (req, res) => {
  const item = await prisma.item.findUnique({ where: { id: req.params.id } });
  const wallet = await prisma.wallet.updateMany({
    where: { userId: req.user.id, balance: { gte: item.price } },
    data: { balance: { decrement: item.price } },
  });
  if (!wallet.count) return res.status(402).json({ error: "Not enough coins" });
  await prisma.order.create({ data: { userId: req.user.id, itemId: item.id, status: "paid" } });
  res.json({ ok: true });
});
