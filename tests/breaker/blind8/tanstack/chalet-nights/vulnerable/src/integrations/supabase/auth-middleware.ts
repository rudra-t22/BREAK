import { createMiddleware } from "@tanstack/react-start";
import { getRequestHeader } from "@tanstack/react-start/server";
import { supabase } from "./client";
import { supabaseAdmin } from "./client.server";

export const requireSupabaseAuth = createMiddleware({ type: "function" })
  .client(async ({ next }) => {
    const { data } = await supabase.auth.getSession();
    return next({ headers: { Authorization: `Bearer ${data.session?.access_token ?? ""}` } });
  })
  .server(async ({ next }) => {
    const token = getRequestHeader("authorization")?.replace("Bearer ", "");
    if (!token) throw new Error("Unauthorized");
    const { data, error } = await supabaseAdmin.auth.getUser(token);
    if (error || !data.user) throw new Error("Unauthorized");
    return next({ context: { userId: data.user.id } });
  });
