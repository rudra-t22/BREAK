import { createMiddleware } from "@tanstack/react-start";
import { getRequestHeader } from "@tanstack/react-start/server";
import { createClient } from "@supabase/supabase-js";
import { supabase } from "./client";

export const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, {
  auth: { persistSession: false },
});

export const withUser = createMiddleware({ type: "function" })
  .client(async ({ next }) => {
    const { data } = await supabase.auth.getSession();
    return next({ headers: { authorization: `Bearer ${data.session?.access_token}` } });
  })
  .server(async ({ next }) => {
    const token = getRequestHeader("authorization")?.slice("Bearer ".length) ?? "";
    const { data } = await supabaseAdmin.auth.getUser(token);
    if (!data.user) throw new Response("Unauthorized", { status: 401 });
    return next({ context: { user: data.user } });
  });
