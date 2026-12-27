import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

export async function POST() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response(null, { status: 401 });

  const [account] = await db.select().from(accounts).where(eq(accounts.userId, user.id));
  if (account?.trialStartedAt) {
    return Response.json({ error: "Trial already used" }, { status: 400 });
  }

  const ends = new Date(Date.now() + 14 * 86_400_000);
  await db
    .update(accounts)
    .set({ trialStartedAt: new Date(), trialEndsAt: ends })
    .where(eq(accounts.userId, user.id));

  return Response.json({ ends });
}
