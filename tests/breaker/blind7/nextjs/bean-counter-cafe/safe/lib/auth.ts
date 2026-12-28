import { jwtVerify, SignJWT } from "jose";
import { cookies } from "next/headers";

const key = new TextEncoder().encode(process.env.JWT_SECRET);

export async function setLogin(customerId: number) {
  const jwt = await new SignJWT({})
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(String(customerId))
    .setExpirationTime("3d")
    .sign(key);
  const jar = await cookies();
  jar.set("cafe", jwt, { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production" });
}

export async function customerId(): Promise<number | null> {
  const jwt = (await cookies()).get("cafe")?.value;
  if (!jwt) return null;
  try {
    const { payload } = await jwtVerify(jwt, key, { algorithms: ["HS256"] });
    return Number(payload.sub);
  } catch {
    return null;
  }
}
