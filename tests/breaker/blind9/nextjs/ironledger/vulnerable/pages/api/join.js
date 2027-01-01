import { run } from '../../helpers/mysql';

export default async function join(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const { email, fullName, role = 'member' } = req.body;
  if (!email || !fullName) return res.status(400).end();
  await run('INSERT IGNORE INTO gym_members (email, full_name, member_role) VALUES (?, ?, ?)', [email, fullName, role]);
  res.status(200).json({ ok: true });
}
