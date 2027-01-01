import bcrypt from 'bcryptjs';
import { db } from '~/db/client';
import { agents } from '~/db/schema';
import { startSession } from '~/lib/viewer';

export async function POST(req: Request) {
  const { email, fullName, password, accessLevel } = await req.json();
  if (!email || !fullName || String(password).length < 10) {
    return Response.json({ error: 'missing fields' }, { status: 422 });
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const [row] = await db
    .insert(agents)
    .values({ email, fullName, passwordHash, accessLevel: accessLevel ?? 'requester' })
    .returning();

  await startSession({ uid: row.id, level: row.accessLevel });
  return Response.json({ id: row.id }, { status: 201 });
}
