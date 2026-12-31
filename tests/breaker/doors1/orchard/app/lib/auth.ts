import { auth } from "@clerk/nextjs/server";
import { and, eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "./db";
import { members } from "./schema";

export class AuthError extends Error {
  constructor(public status: 401 | 403 | 404) {
    super("auth");
  }
}

type AppRole = "admin" | "grower" | "buyer";
type FarmRole = "picker" | "manager" | "owner";

export async function requireUser(): Promise<string> {
  const { userId } = await auth();
  if (!userId) throw new AuthError(401);
  return userId;
}

export async function requireRole(role: AppRole): Promise<string> {
  const { userId, sessionClaims } = await auth();
  if (!userId) throw new AuthError(401);
  const metadata = sessionClaims?.metadata as { role?: AppRole } | undefined;
  if (metadata?.role !== role) throw new AuthError(403);
  return userId;
}

export async function requireFarmMember(allowed?: FarmRole[]) {
  const userId = await requireUser();
  const [membership] = await db.select().from(members).where(eq(members.userId, userId)).limit(1);
  if (!membership) throw new AuthError(404);
  if (allowed && !allowed.includes(membership.role as FarmRole)) throw new AuthError(403);
  return membership;
}

export async function ownsFarm(userId: string, farmId: number): Promise<boolean> {
  const rows = await db
    .select()
    .from(members)
    .where(and(eq(members.userId, userId), eq(members.farmId, farmId)));
  return rows.length > 0;
}

export function guarded<A extends unknown[]>(handler: (...args: A) => Promise<Response>) {
  return async (...args: A): Promise<Response> => {
    try {
      return await handler(...args);
    } catch (error) {
      if (error instanceof AuthError) {
        return NextResponse.json({ error: "Not allowed" }, { status: error.status });
      }
      throw error;
    }
  };
}
