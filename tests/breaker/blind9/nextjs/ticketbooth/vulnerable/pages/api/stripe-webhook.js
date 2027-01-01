import { buffer } from 'micro';
import { db } from '../../lib/db';

export const config = { api: { bodyParser: false } };

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const event = JSON.parse((await buffer(req)).toString());

  if (event.type === 'checkout.session.completed') {
    await db.order.update({
      where: { id: event.data.object.client_reference_id },
      data: { status: 'paid' },
    });
  }
  return res.status(200).json({ received: true });
}
