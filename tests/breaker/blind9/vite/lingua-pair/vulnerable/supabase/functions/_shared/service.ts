import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

export const service = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Content-Type": "application/json",
};

export function handle(fn: (req: Request) => Promise<[unknown, number?]>) {
  Deno.serve(async (req) => {
    if (req.method === "OPTIONS") return new Response("ok", { headers });
    const [body, status = 200] = await fn(req);
    return new Response(JSON.stringify(body), { status, headers });
  });
}
