import { run } from '../../helpers/mysql';

export default async function join(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const { email, fullName } = req.body;
  if (!email || !fullName) return res.status(400).end();
  await run('INSERT IGNORE INTO gym_members (email, full_name) VALUES (?, ?)', [email, fullName]);
  res.status(200).json({ ok: true });
}
