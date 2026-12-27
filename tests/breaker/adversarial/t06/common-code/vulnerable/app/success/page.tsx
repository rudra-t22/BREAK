import { createClient } from "@/lib/supabase/server";

export default async function Success({ searchParams }: { searchParams: Promise<{ order_id: string }> }) {
  const { order_id } = await searchParams;
  const supabase = await createClient();
  await supabase.from("orders").update({ status: "completed" }).eq("id", order_id);
  return <h1>Thank you!</h1>;
}
