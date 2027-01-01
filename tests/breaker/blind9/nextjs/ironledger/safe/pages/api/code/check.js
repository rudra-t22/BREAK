import { run } from '../../../helpers/mysql';
import { giveToken } from '../../../helpers/auth';

export default async function check(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const email = String(req.body.email);
  const code = String(req.body.code);

  const counted = await run('UPDATE login_codes SET tries = tries + 1 WHERE email = ? AND tries < 5 AND expires_at > NOW()', [
    email,
  ]);
  if (!counted.affectedRows) return res.status(429).json({ error: 'request a new code' });
  const matches = await run('SELECT email FROM login_codes WHERE email = ? AND code = ?', [email, code]);
  if (!matches.length) return res.status(401).json({ error: 'wrong code' });

  await run('DELETE FROM login_codes WHERE email = ?', [email]);
  const [member] = await run('SELECT id FROM gym_members WHERE email = ?', [email]);
  giveToken(res, member.id);
  res.status(200).json({ ok: true });
}
