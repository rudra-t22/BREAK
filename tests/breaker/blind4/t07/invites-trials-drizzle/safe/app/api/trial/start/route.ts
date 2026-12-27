import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });

  const ends = new Date(Date.now() + 14 * 86_400_000);
  const started = await db
    .update(accounts)
    .set({ trialStartedAt: new Date(), trialEndsAt: ends })
    .where(and(eq(accounts.userId, user.id), isNull(accounts.trialStartedAt)))
    .returning();

  if (started.length === 0) {
    return Response.json({ error: "Trial already used" }, { status: 400 });
  }
  return Response.json({ ends });
}
