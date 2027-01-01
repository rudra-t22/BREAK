import { SignJWT, jwtVerify } from 'jose';

const secret = () => new TextEncoder().encode(process.env.SESSION_SECRET!);

export type Viewer = { uid: number; level: string };

export async function seal(viewer: Viewer) {
  return new SignJWT(viewer).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('8h').sign(secret());
}

export async function unseal(token: string | undefined): Promise<Viewer | null> {
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, secret(), { algorithms: ['HS256'] });
    return { uid: payload.uid as number, level: payload.level as string };
  } catch {
    return null;
  }
}
