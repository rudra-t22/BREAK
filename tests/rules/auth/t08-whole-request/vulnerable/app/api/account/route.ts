import { createClient } from "@/lib/supabase/server";

export async function PUT(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  await supabase.from("profiles").update(await req.json()).eq("id", user!.id);
  return Response.json({ ok: true });
}

export async function POST(req: Request) {
  const body = await req.json();
  const supabase = await createClient();
  const { error } = await supabase
    .from("profiles")
    .insert([{ ...body, created_at: new Date() }]);
  return Response.json({ ok: !error });
}
