import { jwtVerify } from "jose";

const SESSION_TOKEN_NAME = "acme.session-token";
const key = new TextEncoder().encode(process.env.JWT_SECRET);

export async function readSession(cookies: Map<string, string>) {
  const token = cookies.get(SESSION_TOKEN_NAME);
  if (!token) return null;
  const { payload } = await jwtVerify(token, key);
  return payload.sub ?? null;
}
