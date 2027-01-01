import { zValidator } from "@hono/zod-validator";
const Profile = z.object({
  display_name: z.string().min(2).max(40),
  country: z.string().length(2),
  role: z.string(),
});
export const profile = new Hono()
  .use(withUser)
  .put("/", zValidator("json", Profile), async (c) => {
    const row = { ...c.req.valid("json"), id: c.get("userId") };
    await db.from("profiles").upsert(row);
    return c.json({ ok: true });
  });
