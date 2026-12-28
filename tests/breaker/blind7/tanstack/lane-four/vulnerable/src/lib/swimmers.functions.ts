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
    await currentProfile();
    const { data: form } = await db.from("medical_forms").select("*").eq("id", data.formId).single();
    if (!form) throw new Error("Form not found");
    return form;
  });
