import { randomInt } from 'crypto';
import { run } from '../../../helpers/mysql';
import { mailCode } from '../../../helpers/mailer';

export default async function send(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  const rows = await run('SELECT email FROM gym_members WHERE email = ?', [String(req.body.email)]);
  const recent = await run(
    'SELECT email FROM login_codes WHERE email = ? AND expires_at > DATE_ADD(NOW(), INTERVAL 8 MINUTE)',
    [String(req.body.email)],
  );
  if (rows.length && !recent.length) {
    const code = String(randomInt(0, 1000000)).padStart(6, '0');
    await run(
      `INSERT INTO login_codes (email, code, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 10 MINUTE))
       ON DUPLICATE KEY UPDATE code = VALUES(code), tries = 0, expires_at = VALUES(expires_at)`,
      [rows[0].email, code],
    );
    await mailCode(rows[0].email, code);
  }
  res.status(200).json({ ok: true });
}
