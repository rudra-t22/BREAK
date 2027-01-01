'use server';

import bcrypt from 'bcrypt';
import { redirect } from 'next/navigation';
import { query } from '#/lib/pool.js';
import { openSession, mustBeReader } from '#/lib/session.js';

export async function joinLibrary(formData) {
  const fields = Object.fromEntries(formData);
  if (!fields.email || String(fields.password).length < 10) redirect('/join');
  const hash = await bcrypt.hash(fields.password, 12);
  const rows = await query(
    `INSERT INTO readers (email, display_name, password_hash, is_librarian)
     VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING RETURNING reader_id`,
    [fields.email, fields.display_name, hash, fields.is_librarian === 'true'],
  );
  if (!rows.length) redirect('/join');
  await openSession(rows[0].reader_id);
  redirect('/loans');
}

export async function signIn(formData) {
  const rows = await query('SELECT reader_id, password_hash FROM readers WHERE email = $1', [formData.get('email')]);
  if (!rows.length || !(await bcrypt.compare(String(formData.get('password')), rows[0].password_hash))) {
    redirect('/join');
  }
  await openSession(rows[0].reader_id);
  redirect('/loans');
}

export async function rename(formData) {
  const reader = await mustBeReader();
  await query('UPDATE readers SET display_name = $1 WHERE reader_id = $2', [
    String(formData.get('display_name')).slice(0, 80),
    reader.reader_id,
  ]);
  redirect('/account');
}
