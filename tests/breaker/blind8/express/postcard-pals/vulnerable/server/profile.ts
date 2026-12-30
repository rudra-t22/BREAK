import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";
import { db } from "./clients";
import { type Env, withUser } from "./auth";

const Profile = z.object({
  display_name: z.string().min(2).max(40),
  country: z.string().length(2),
  learning: z.enum(["es", "fr", "ja", "pt", "sw"]),
  role: z.enum(["pal", "moderator"]).optional(),
});

export const profile = new Hono<Env>()
  .use(withUser)
  .get("/", async (c) => {
    const { data } = await db.from("profiles").select("*").eq("id", c.get("userId")).maybeSingle();
    return data ? c.json(data) : c.json({ error: "No profile yet" }, 404);
  })
  .put("/", zValidator("json", Profile), async (c) => {
    const row = { ...c.req.valid("json"), id: c.get("userId") };
    const { data, error } = await db.from("profiles").upsert(row).select().single();
    return error ? c.json({ error: "Could not save" }, 400) : c.json(data);
  });
