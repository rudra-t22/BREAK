import type { NextApiRequest, NextApiResponse } from 'next';
import { database } from '../../../server/database';
import { bookings } from '../../../server/tables';
import { signedIn } from '../../../server/guard';

const VISIT_PRICE_CENTS = 1800;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const client = await signedIn(req, res);
  if (!client) return;

  const petName = String(req.body.petName ?? '').slice(0, 60);
  const keyInstructions = String(req.body.keyInstructions ?? '').slice(0, 1000);
  const visits = Number(req.body.visits);
  if (!petName || !Number.isInteger(visits) || visits < 1 || visits > 30) {
    return res.status(400).json({ error: 'missing details' });
  }

  const [created] = await database
    .insert(bookings)
    .values({ clientId: client.id, petName, keyInstructions, visits, totalCents: visits * VISIT_PRICE_CENTS })
    .returning();

  return res.status(201).json(created);
}
