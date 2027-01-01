import type { NextApiRequest, NextApiResponse } from 'next';
import { eq } from 'drizzle-orm';
import { database } from '../../../server/database';
import { bookings } from '../../../server/tables';
import { signedIn } from '../../../server/guard';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const client = await signedIn(req, res);
  if (!client) return;
  const bookingId = Number(req.query.bookingId);

  if (req.method === 'GET') {
    const [found] = await database.select().from(bookings).where(eq(bookings.id, bookingId));
    return found ? res.json(found) : res.status(404).end();
  }

  if (req.method === 'DELETE') {
    await database.delete(bookings).where(eq(bookings.id, bookingId));
    return res.status(204).end();
  }

  return res.status(405).end();
}
