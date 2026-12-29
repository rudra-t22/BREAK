import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { currentProfile, db } from "@/server/supabase";

const ProfileForm = z
  .object({
    name: z.string().min(1).max(60),
    avatar_color: z.string().regex(/^#[0-9a-f]{6}$/i),
  })
  .passthrough();

export const saveProfile = createServerFn({ method: "POST" })
  .inputValidator(ProfileForm)
  .handler(async ({ data }) => {
    const me = await currentProfile();
    const { error } = await db.from("profiles").update(data).eq("id", me.id);
    if (error) throw new Error("Could not save your profile");
    return { saved: true };
  });
