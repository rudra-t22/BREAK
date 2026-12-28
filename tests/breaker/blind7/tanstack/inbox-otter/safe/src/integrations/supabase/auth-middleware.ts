import { createMiddleware } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { supabase } from "./client";
import { supabaseAdmin } from "./client.server";

export const requireUser = createMiddleware({ type: "function" })
  .client(async ({ next }) => {
    const { data } = await supabase.auth.getSession();
    return next({ headers: { Authorization: `Bearer ${data.session?.access_token ?? ""}` } });
  })
  .server(async ({ next }) => {
    const token = getRequest().headers.get("Authorization")?.replace(/^Bearer /, "");
    const { data } = await supabaseAdmin.auth.getUser(token ?? "");
    if (!data.user) throw new Error("Unauthorized");
    return next({ context: { userId: data.user.id } });
  });

export const requireAgent = createMiddleware({ type: "function" })
  .middleware([requireUser])
  .server(async ({ next, context }) => {
    const { data } = await supabaseAdmin
      .from("user_roles")
      .select("role")
      .eq("user_id", context.userId)
      .in("role", ["agent", "owner"])
      .limit(1);
    if (!data?.length) throw new Error("Agents only");
    return next();
  });
