import { createMiddleware } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { createClient } from "@supabase/supabase-js";
import { supabase as browserClient } from "./client";

export const requireSupabaseAuth = createMiddleware({ type: "function" })
  .client(async ({ next }) => {
    const { data } = await browserClient.auth.getSession();
    return next({ headers: { Authorization: `Bearer ${data.session?.access_token ?? ""}` } });
  })
  .server(async ({ next }) => {
    const header = getRequest().headers.get("authorization");
    const token = header?.replace("Bearer ", "");
    if (!token) throw new Error("Unauthorized: no session");

    const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_PUBLISHABLE_KEY!, {
      global: { headers: { Authorization: `Bearer ${token}` } },
      auth: { persistSession: false },
    });
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) throw new Error("Unauthorized: invalid session");

    return next({ context: { supabase, userId: data.user.id } });
  });
