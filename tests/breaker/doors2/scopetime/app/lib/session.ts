import { jwtVerify, SignJWT } from "jose";
import { cookies } from "next/headers";
import type { Role } from "./db";
import { env } from "./env";

export const COOKIE = "scope_night";

export interface Viewer {
  id: string;
  role: Role;
}

export async function mintSession(viewer: Viewer): Promise<string> {
  return new SignJWT({ role: viewer.role })
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(viewer.id)
    .setExpirationTime("10h")
    .sign(env.sessionSecret);
}

function visitor(): Viewer | null {
  return env.preview ? { id: "preview-guest", role: "astronomer" } : null;
}

export async function readSession(): Promise<Viewer | null> {
  const token = (await cookies()).get(COOKIE)?.value;
  if (!token) return visitor();
  try {
    const { payload } = await jwtVerify(token, env.sessionSecret, { algorithms: ["HS256"] });
    return { id: String(payload.sub), role: payload.role as Role };
  } catch {
    return null;
  }
}
