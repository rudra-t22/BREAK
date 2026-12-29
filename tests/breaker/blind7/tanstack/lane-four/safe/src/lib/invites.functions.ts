import { randomBytes } from "node:crypto";
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { currentProfile, db } from "@/server/supabase";

const WEEK = 7 * 24 * 60 * 60 * 1000;

export const createInvite = createServerFn({ method: "POST" }).handler(async () => {
  const me = await currentProfile();
  if (me.role !== "coach") throw new Error("Only coaches can invite");

  const code = randomBytes(16).toString("base64url");
  const { error } = await db.from("team_invites").insert({
    code,
    team_id: me.team_id,
    expires_at: new Date(Date.now() + WEEK).toISOString(),
  });
  if (error) throw new Error("Could not create the invite");
  return { link: `${process.env.SITE_URL}/join?code=${code}` };
});

// Invites can be shared with the whole family, so they stay valid until they expire
export const joinTeam = createServerFn({ method: "POST" })
  .inputValidator(z.object({ code: z.string().min(6).max(64) }))
  .handler(async ({ data }) => {
    const me = await currentProfile();
    if (me.role !== "swimmer") throw new Error("Only swimmers join with an invite");
    const { data: invite } = await db
      .from("team_invites")
      .select("team_id")
      .eq("code", data.code)
      .gt("expires_at", new Date().toISOString())
      .maybeSingle();
    if (!invite) throw new Error("This invite is not valid");
    await db.from("profiles").update({ team_id: invite.team_id }).eq("id", me.id);
    return { teamId: invite.team_id };
  });
