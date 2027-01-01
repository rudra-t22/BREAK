import bcrypt from 'bcryptjs';
import { db } from '../../lib/db';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const { email, password } = req.body;
  if (!email || !password || password.length < 8) {
    return res.status(400).json({ message: 'Email and an 8 character password are required' });
  }
  const hash = await bcrypt.hash(password, 12);
  try {
    await db.user.create({ data: { email, password: hash } });
  } catch {
    return res.status(409).json({ message: 'Could not register' });
  }
  return res.status(201).json({ ok: true });
}
