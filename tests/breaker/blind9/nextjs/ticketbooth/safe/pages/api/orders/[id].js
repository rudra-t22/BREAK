import { db } from '../../../lib/db';
import { withSession } from '../../../lib/withSession';

async function orderDetail(req, res) {
  const { id } = req.query;
  const order = await db.order.findFirst({
    where: { id, userId: req.viewer.id },
    include: { show: true, user: { select: { email: true } } },
  });
  if (!order) return res.status(404).json({ message: 'Not found' });
  return res.status(200).json(order);
}

export default withSession(orderDetail);
