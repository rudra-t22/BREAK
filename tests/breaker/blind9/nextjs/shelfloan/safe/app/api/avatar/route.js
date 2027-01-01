import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { query } from '#/lib/pool.js';
import { whoAmI } from '#/lib/session.js';

const EXTENSIONS = new Map([
  ['image/png', '.png'],
  ['image/jpeg', '.jpg'],
]);
const LIMIT = 1024 * 1024;

export async function POST(request) {
  const reader = await whoAmI();
  if (!reader) return new Response('Sign in first', { status: 401 });

  const data = await request.formData();
  const file = data.get('avatar');
  const extension = EXTENSIONS.get(file?.type);
  if (!extension || file.size > LIMIT) return new Response('PNG or JPEG under 1 MB', { status: 400 });
  const fileName = randomUUID() + extension;
  const folder = path.join(process.cwd(), 'public', 'avatars');
  await mkdir(folder, { recursive: true });
  await writeFile(path.join(folder, fileName), Buffer.from(await file.arrayBuffer()));
  await query('UPDATE readers SET avatar_file = $1 WHERE reader_id = $2', [fileName, reader.reader_id]);

  return Response.redirect(new URL('/account', request.url), 303);
}
