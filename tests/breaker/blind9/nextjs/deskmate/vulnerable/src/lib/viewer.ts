import { cookies } from 'next/headers';
import { unseal, seal, Viewer } from './token';

export async function getViewer() {
  return unseal(cookies().get('dm_session')?.value);
}

export async function startSession(viewer: Viewer) {
  cookies().set('dm_session', await seal(viewer), {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
  });
}
