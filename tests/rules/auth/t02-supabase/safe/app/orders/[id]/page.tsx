import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

type Props = { params: Promise<{ id: string }> };

export default async function OrderPage({ params }: Props) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  const { data: order } = await supabase
    .from("orders")
    .select("*, items(*)")
    .eq("id", id)
    .eq("user_id", user?.id)
    .single();
  if (!order) notFound();
  return <h1>Order {order.id}</h1>;
}
