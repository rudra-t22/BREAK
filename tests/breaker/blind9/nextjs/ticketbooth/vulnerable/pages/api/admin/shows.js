import { db } from '../../../lib/db';
import { withSession } from '../../../lib/withSession';

async function manageShows(req, res) {
  if (req.method === 'POST') {
    const { title, startsAt, priceCents } = req.body;
    if (!title || !Number.isInteger(priceCents) || priceCents <= 0) {
      return res.status(400).json({ message: 'Invalid show' });
    }
    const show = await db.show.create({ data: { title, startsAt: new Date(startsAt), priceCents } });
    return res.status(201).json(show);
  }
  return res.status(405).end();
}

export default withSession(manageShows);
