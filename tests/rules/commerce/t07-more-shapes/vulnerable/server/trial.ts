import { createServerFn } from "@tanstack/react-start";
import { eq } from "drizzle-orm";
import { db } from "../lib/drizzle";
import { studios, passes } from "../lib/schema";
import { studioId } from "../lib/session";

export const startTrial = createServerFn({ method: "POST" }).handler(async () => {
  const id = await studioId();
  const [studio] = await db.select().from(studios).where(eq(studios.id, id));
  if (studio.trialStartedAt) throw new Error("One trial per studio");
  await db.update(studios).set({ trialStartedAt: new Date() }).where(eq(studios.id, id));
});

export const enterWithPass = createServerFn({ method: "POST" })
  .validator((d: { pass: string }) => d)
  .handler(async ({ data }) => {
    const [pass] = await db.select().from(passes).where(eq(passes.number, data.pass));
    if (!pass || pass.uses >= pass.limit) throw new Error("This pass is used up");
    await db.update(passes).set({ uses: pass.uses + 1 }).where(eq(passes.number, data.pass));
    return { door: "open" };
  });
