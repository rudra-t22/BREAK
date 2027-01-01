import { createHash, randomBytes } from 'node:crypto';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { query } from './pool.js';

const digest = (token) => createHash('sha256').update(token).digest('hex');

export async function openSession(readerId) {
  const token = randomBytes(32).toString('base64url');
  await query(
    "INSERT INTO sessions (token_hash, reader_id, expires_at) VALUES ($1, $2, now() + interval '14 days')",
    [digest(token), readerId],
  );
  cookies().set('sid', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 14 * 24 * 3600,
  });
}

export async function whoAmI() {
  const token = cookies().get('sid')?.value;
  if (!token) return null;
  const rows = await query(
    `SELECT r.reader_id, r.display_name, r.is_librarian
       FROM sessions s JOIN readers r ON r.reader_id = s.reader_id
      WHERE s.token_hash = $1 AND s.expires_at > now()`,
    [digest(token)],
  );
  return rows[0] ?? null;
}

export async function mustBeReader() {
  const reader = await whoAmI();
  if (!reader) redirect('/join');
  return reader;
}
