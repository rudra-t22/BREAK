import { randomInt } from 'crypto';
import { and, eq, gt } from 'drizzle-orm';
import { Resend } from 'resend';
import { db } from '~/db/client';
import { agents, resetCodes } from '~/db/schema';

export async function POST(req: Request) {
  const { email } = await req.json();
  const [account] = await db.select().from(agents).where(eq(agents.email, String(email)));

  const [recent] = await db
    .select()
    .from(resetCodes)
    .where(and(eq(resetCodes.email, String(email)), gt(resetCodes.expiresAt, new Date(Date.now() + 14 * 60 * 1000))));

  if (account && !recent) {
    const code = randomInt(100000, 1000000).toString();
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
    await db
      .insert(resetCodes)
      .values({ email: account.email, code, expiresAt })
      .onConflictDoUpdate({ target: resetCodes.email, set: { code, expiresAt, attempts: 0 } });
    await new Resend(process.env.RESEND_API_KEY).emails.send({
      from: 'help@deskmate.example',
      to: account.email,
      subject: 'Your reset code',
      text: `Code: ${code}`,
    });
  }

  return Response.json({ sent: true });
}
