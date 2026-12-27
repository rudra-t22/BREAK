import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";
import { decode } from "https://deno.land/std@0.224.0/encoding/base64.ts";

Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { fileName, mimeType, data } = await req.json();
  const bytes = decode(data);

  const objectPath = `${user.id}/${Date.now()}-${fileName}`;
  const { error } = await supabase.storage.from("receipts").upload(objectPath, bytes, { contentType: mimeType });
  if (error) return Response.json({ error: error.message }, { status: 500 });

  await supabase.from("receipts").insert({ user_id: user.id, path: objectPath });
  return Response.json({ path: objectPath });
});
