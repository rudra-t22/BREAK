import { SignJWT, jwtVerify } from "jose";

const JWT_SECRET = "FAKE-acme-session-signing-key-93fk2";
const key = new TextEncoder().encode(JWT_SECRET);

export const SESSION_COOKIE = "session_token";

export function signSession(userId: string) {
  return new SignJWT({ sub: userId })
    .setProtectedHeader({ alg: "HS256" })
    .setExpirationTime("7d")
    .sign(key);
}

export async function readSession(token: string) {
  const { payload } = await jwtVerify(token, key);
  return payload.sub;
}
