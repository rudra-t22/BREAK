import { createClient } from "@/lib/supabase/server";

export async function GET(request: Request) {
  const plan = new URL(request.url).searchParams.get("plan");
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  await supabase.from("profiles").update({ plan }).eq("id", user.id);
  return Response.redirect(new URL("/dashboard", request.url));
}
