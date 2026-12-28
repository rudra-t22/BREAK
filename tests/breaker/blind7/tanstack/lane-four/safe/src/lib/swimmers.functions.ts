import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { currentProfile, db } from "@/server/supabase";

export const listTeammates = createServerFn({ method: "GET" }).handler(async () => {
  const me = await currentProfile();
  const { data } = await db.from("profiles").select("id, name, avatar_color").eq("team_id", me.team_id);
  return data ?? [];
});

export const getMedicalForm = createServerFn({ method: "GET" })
  .inputValidator(z.object({ formId: z.string().uuid() }))
  .handler(async ({ data }) => {
    const me = await currentProfile();
    const { data: row } = await db
      .from("medical_forms")
      .select("*, profiles!inner(team_id)")
      .eq("id", data.formId)
      .single();

    const isOwn = row?.swimmer_id === me.id;
    const isTheirCoach = me.role === "coach" && me.team_id !== null && row?.profiles.team_id === me.team_id;
    if (!row || !(isOwn || isTheirCoach)) throw new Error("Form not found");

    const { profiles: _team, ...form } = row;
    return form;
  });
