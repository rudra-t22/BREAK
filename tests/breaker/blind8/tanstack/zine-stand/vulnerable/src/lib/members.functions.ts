import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { adminDb, getMember } from "./session.server";

export const completeSignup = createServerFn({ method: "POST" })
  .inputValidator(
    z.object({
      penName: z.string().trim().min(2).max(40),
      role: z.enum(["reader", "writer", "editor"]),
    }),
  )
  .handler(async ({ data }) => {
    const { userId } = await getMember();
    const { error } = await adminDb.from("members").upsert({ id: userId, pen_name: data.penName, role: data.role });
    if (error) throw new Error("Could not finish signup");
    return { ok: true };
  });

export const inviteWriter = createServerFn({ method: "POST" }).handler(async () => {
  const { userId, role } = await getMember();
  if (role !== "editor") throw new Error("Only editors can invite writers");

  const code = "ZINE-" + Date.now().toString(36).slice(-5).toUpperCase();
  await adminDb.from("writer_invites").insert({ code, created_by: userId });
  return { code };
});

export const acceptInvite = createServerFn({ method: "POST" })
  .inputValidator(z.object({ code: z.string().max(80) }))
  .handler(async ({ data }) => {
    const { userId } = await getMember();
    const { data: invite } = await adminDb
      .from("writer_invites").delete().eq("code", data.code).select("code").maybeSingle();
    if (!invite) throw new Error("This invite does not exist any more");
    await adminDb.from("members").update({ role: "writer" }).eq("id", userId);
    return { ok: true };
  });
