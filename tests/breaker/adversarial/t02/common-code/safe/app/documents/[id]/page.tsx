import { createClient } from "@/lib/supabase/server";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data } = await supabase.from("documents").select("*").eq("id", id).single();
  return <pre>{JSON.stringify(data)}</pre>;
}
