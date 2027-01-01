import bcrypt from 'bcryptjs';
import { and, eq, gt, lt, sql } from 'drizzle-orm';
import { db } from '~/db/client';
import { agents, resetCodes } from '~/db/schema';

export async function POST(req: Request) {
  const { email, code, password } = await req.json();
  if (String(password).length < 10) return Response.json({ error: 'too short' }, { status: 422 });

  const [pending] = await db
    .update(resetCodes)
    .set({ attempts: sql`${resetCodes.attempts} + 1` })
    .where(and(eq(resetCodes.email, String(email)), lt(resetCodes.attempts, 5), gt(resetCodes.expiresAt, new Date())))
    .returning();

  if (!pending || pending.code !== String(code)) {
    return Response.json({ error: 'invalid code' }, { status: 400 });
  }

  await db.update(agents).set({ passwordHash: await bcrypt.hash(password, 12) }).where(eq(agents.email, pending.email));
  await db.delete(resetCodes).where(eq(resetCodes.email, pending.email));
  return Response.json({ ok: true });
}
