import jwt from 'jsonwebtoken';
import { parse, serialize } from 'cookie';
import { run } from './mysql';

export function giveToken(res, memberId) {
  const token = jwt.sign({ sub: String(memberId) }, process.env.TOKEN_SECRET, { expiresIn: '7d' });
  res.setHeader(
    'Set-Cookie',
    serialize('iron', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      path: '/',
    }),
  );
}

export async function memberFrom(req) {
  const token = parse(req.headers.cookie || '').iron;
  if (!token) return null;
  try {
    const { sub } = jwt.verify(token, process.env.TOKEN_SECRET, { algorithms: ['HS256'] });
    const rows = await run('SELECT id, email, full_name, member_role, balance_cents, guest_passes FROM gym_members WHERE id = ?', [
      sub,
    ]);
    return rows[0] || null;
  } catch {
    return null;
  }
}
