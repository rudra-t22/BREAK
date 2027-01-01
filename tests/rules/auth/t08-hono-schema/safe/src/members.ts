const input = z.object({ nickname: z.string(), town: z.string() });
export const app = new Hono();
app.patch("/me", signedIn, zValidator("json", input), async (c) => {
  const changes = c.req.valid("json");
  await db.update(members).set(changes).where(eq(members.id, c.get("userId")));
  return c.json({ ok: true });
});
