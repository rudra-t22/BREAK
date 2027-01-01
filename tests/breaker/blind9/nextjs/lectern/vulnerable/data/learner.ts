import { redirect } from 'next/navigation';
import { auth } from '@/auth';

export async function learnerId() {
  const session = await auth();
  if (!session?.user?.id) redirect('/api/auth/signin');
  return session.user.id;
}
