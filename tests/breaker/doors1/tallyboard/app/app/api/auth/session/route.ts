import { cookies } from "next/headers";
import { z } from "zod";
import { adminAuth } from "@/lib/firebase";
import { fail, ok } from "@/lib/http";
import { SESSION_COOKIE } from "@/lib/session";

const FIVE_DAYS = 5 * 24 * 60 * 60 * 1000;

export async function POST(request: Request) {
  const { idToken } = z.object({ idToken: z.string().min(20) }).parse(await request.json());
  try {
    const cookie = await adminAuth.createSessionCookie(idToken, { expiresIn: FIVE_DAYS });
    const jar = await cookies();
    jar.set(SESSION_COOKIE, cookie, {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: FIVE_DAYS / 1000,
    });
    return ok({ signedIn: true });
  } catch {
    return fail(401, "Bad token");
  }
}

export async function DELETE() {
  const jar = await cookies();
  jar.delete(SESSION_COOKIE);
  return ok({ signedIn: false });
}
