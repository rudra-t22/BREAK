import { redirect } from 'next/navigation';
import bcrypt from 'bcryptjs';
import { eq } from 'drizzle-orm';
import { db } from '~/db/client';
import { agents } from '~/db/schema';
import { startSession } from '~/lib/viewer';

export default function SignIn() {
  async function signIn(data: FormData) {
    'use server';
    const email = String(data.get('email'));
    const [account] = await db.select().from(agents).where(eq(agents.email, email));
    if (!account || !(await bcrypt.compare(String(data.get('password')), account.passwordHash))) {
      redirect('/sign-in?failed=1');
    }
    await startSession({ uid: account.id, level: account.accessLevel });
    redirect('/');
  }

  return (
    <form action={signIn}>
      <input name="email" type="email" required />
      <input name="password" type="password" required />
      <button>Sign in</button>
    </form>
  );
}
