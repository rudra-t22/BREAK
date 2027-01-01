import type { NextApiRequest, NextApiResponse } from 'next';
import { and, eq } from 'drizzle-orm';
import { database } from '../../../server/database';
import { bookings } from '../../../server/tables';
import { signedIn } from '../../../server/guard';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const client = await signedIn(req, res);
  if (!client) return;
  const mine = and(eq(bookings.id, Number(req.query.bookingId)), eq(bookings.clientId, client.id));

  if (req.method === 'GET') {
    const [found] = await database.select().from(bookings).where(mine);
    return found ? res.json(found) : res.status(404).end();
  }

  if (req.method === 'DELETE') {
    await database.delete(bookings).where(mine);
    return res.status(204).end();
  }

  return res.status(405).end();
}
