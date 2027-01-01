import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { query } from '#/lib/pool.js';
import { whoAmI } from '#/lib/session.js';

export async function POST(request) {
  const reader = await whoAmI();
  if (!reader) return new Response('Sign in first', { status: 401 });

  const data = await request.formData();
  const file = data.get('avatar');
  const fileName = randomUUID() + path.extname(file.name);
  const folder = path.join(process.cwd(), 'public', 'avatars');
  await mkdir(folder, { recursive: true });
  await writeFile(path.join(folder, fileName), Buffer.from(await file.arrayBuffer()));
  await query('UPDATE readers SET avatar_file = $1 WHERE reader_id = $2', [fileName, reader.reader_id]);

  return Response.redirect(new URL('/account', request.url), 303);
}
