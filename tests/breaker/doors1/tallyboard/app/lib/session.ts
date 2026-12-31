import { cookies } from "next/headers";
import { adminAuth } from "./firebase";
import { fail, HttpFail } from "./http";

export const SESSION_COOKIE = "tb_session";

export interface Session {
  uid: string;
  email: string;
}

export async function getSession(): Promise<Session | null> {
  const jar = await cookies();
  const value = jar.get(SESSION_COOKIE)?.value;
  if (!value) return null;
  try {
    const decoded = await adminAuth.verifySessionCookie(value, true);
    return { uid: decoded.uid, email: decoded.email ?? "" };
  } catch {
    return null;
  }
}

export async function requireSession(): Promise<Session> {
  const session = await getSession();
  if (!session) throw new HttpFail(401, "Sign in");
  return session;
}

type Handler<C> = (request: Request, context: C, session: Session) => Promise<Response>;

export function withSession<C>(handler: Handler<C>) {
  return async (request: Request, context: C) => {
    const session = await getSession();
    if (!session) return fail(401, "Sign in");
    try {
      return await handler(request, context, session);
    } catch (error) {
      if (error instanceof HttpFail) return fail(error.status, error.message);
      throw error;
    }
  };
}
