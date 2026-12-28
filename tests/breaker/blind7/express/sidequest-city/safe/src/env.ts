import { createClient } from "@supabase/supabase-js";
import { createMiddleware } from "hono/factory";

export type AppEnv = {
  Bindings: {
    SUPABASE_URL: string;
    SUPABASE_PUBLISHABLE_KEY: string;
    SUPABASE_SERVICE_ROLE_KEY: string;
    OPENAI_API_KEY: string;
  };
  Variables: { playerId: string };
};

/** Server-side client. It skips the row policies, so it never leaves the worker. */
export const serverDb = (env: AppEnv["Bindings"]) =>
  createClient(env.SUPABASE_URL, env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });

export const player = createMiddleware<AppEnv>(async (c, next) => {
  const token = c.req.header("Authorization")?.slice("Bearer ".length) ?? "";
  const { data } = await serverDb(c.env).auth.getUser(token);
  if (!data.user) return c.json({ error: "Join the game first" }, 401);
  c.set("playerId", data.user.id);
  await next();
});
