"use server";

import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/db";
import { invites, members } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

export async function acceptInvite(token: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Sign in to accept");

  const [invite] = await db.select().from(invites).where(eq(invites.token, token));
  if (!invite || invite.acceptedAt) throw new Error("Invite is no longer valid");

  await db.insert(members).values({ teamId: invite.teamId, userId: user.id });
  await db.update(invites).set({ acceptedAt: new Date() }).where(eq(invites.token, token));
}
