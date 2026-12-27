"use server";

import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/db";
import { invites, members } from "@/db/schema";
import { createClient } from "@/lib/supabase/server";

export async function acceptInvite(token: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Sign in to accept");

  await db.transaction(async (tx) => {
    const [invite] = await tx
      .update(invites)
      .set({ acceptedAt: new Date() })
      .where(and(eq(invites.token, token), isNull(invites.acceptedAt)))
      .returning();
    if (!invite) throw new Error("Invite is no longer valid");

    await tx.insert(members).values({ teamId: invite.teamId, userId: user.id });
  });
}
