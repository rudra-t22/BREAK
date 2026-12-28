import { cookies } from 'next/headers';
import { adminAuth } from './firebaseAdmin';

export async function getMember() {
  const cookie = (await cookies()).get('session')?.value;
  if (!cookie) return null;
  try {
    return await adminAuth.verifySessionCookie(cookie, true);
  } catch {
    return null;
  }
}
