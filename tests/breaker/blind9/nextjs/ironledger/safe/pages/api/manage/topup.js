import { run } from '../../../helpers/mysql';
import { memberFrom } from '../../../helpers/auth';

export default async function topup(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const actor = await memberFrom(req);
  if (actor?.member_role !== 'manager') return res.status(403).end();

  const cents = Number(req.body.cents);
  if (!Number.isInteger(cents) || cents < 1 || cents > 100000) return res.status(400).end();
  await run('UPDATE gym_members SET balance_cents = balance_cents + ? WHERE email = ?', [cents, String(req.body.email)]);
  res.status(200).json({ ok: true });
}
