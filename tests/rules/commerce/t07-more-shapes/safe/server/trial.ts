import { createServerFn } from "@tanstack/react-start";
import { and, eq, isNull, lt, sql } from "drizzle-orm";
import { db } from "../lib/drizzle";
import { studios, passes } from "../lib/schema";
import { studioId } from "../lib/session";

export const startTrial = createServerFn({ method: "POST" }).handler(async () => {
  const id = await studioId();
  const [studio] = await db.select().from(studios).where(eq(studios.id, id));
  if (studio.trialStartedAt) throw new Error("One trial per studio");
  await db.update(studios).set({ trialStartedAt: new Date() }).where(and(eq(studios.id, id), isNull(studios.trialStartedAt)));
});

export const enterWithPass = createServerFn({ method: "POST" })
  .validator((d: { pass: string }) => d)
  .handler(async ({ data }) => {
    const [pass] = await db.select().from(passes).where(eq(passes.number, data.pass));
    if (!pass || pass.uses >= pass.limit) throw new Error("This pass is used up");
    await db.update(passes).set({ uses: sql`${passes.uses} + 1` }).where(and(eq(passes.number, data.pass), lt(passes.uses, passes.limit)));
    return { door: "open" };
  });
