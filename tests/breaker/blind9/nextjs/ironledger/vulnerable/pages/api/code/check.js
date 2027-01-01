import { run } from '../../../helpers/mysql';
import { giveToken } from '../../../helpers/auth';

export default async function check(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const email = String(req.body.email);
  const code = String(req.body.code);

  const matches = await run('SELECT email FROM login_codes WHERE email = ? AND code = ? AND expires_at > NOW()', [email, code]);
  if (!matches.length) return res.status(401).json({ error: 'wrong code' });

  await run('DELETE FROM login_codes WHERE email = ?', [email]);
  const [member] = await run('SELECT id FROM gym_members WHERE email = ?', [email]);
  giveToken(res, member.id);
  res.status(200).json({ ok: true });
}
