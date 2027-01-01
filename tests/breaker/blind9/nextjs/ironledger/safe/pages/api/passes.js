import { run } from '../../helpers/mysql';
import { memberFrom } from '../../helpers/auth';

const PASS_CENTS = 900;

export default async function passes(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const member = await memberFrom(req);
  if (!member) return res.status(401).end();

  const count = parseInt(req.body.count, 10);
  if (!Number.isInteger(count) || count < 1 || count > 20) return res.status(400).json({ error: 'how many?' });
  const cost = count * PASS_CENTS;

  const result = await run(
    'UPDATE gym_members SET balance_cents = balance_cents - ?, guest_passes = guest_passes + ? WHERE id = ? AND balance_cents >= ?',
    [cost, count, member.id, cost],
  );
  if (!result.affectedRows) return res.status(402).json({ error: 'not enough balance' });
  res.status(200).json({ ok: true });
}
