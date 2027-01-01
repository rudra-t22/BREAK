import { headers, json, service, whoIs } from "../_shared/http.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  const user = await whoIs(req);
  if (!user) return json({ error: "sign in" }, 401);

  const { data: residents } = await service().from("residents").select("full_name, flat_number, role").order("flat_number");
  return json({ residents });
});
