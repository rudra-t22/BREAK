import { z } from "zod";
import { createClient } from "@/lib/supabase/server";

const orderSchema = z.object({
  id: z.string().uuid(),
  status: z.enum(["pending", "shipped", "refunded", "cancelled"]),
  quantity: z.number(),
  created_at: z.string(),
});

export async function getMyOrders(userId: string) {
  const supabase = await createClient();
  const { data } = await supabase.from("orders").select().eq("user_id", userId);
  return z.array(orderSchema).parse(data);
}

export async function refundOneItem(userId: string, order: z.infer<typeof orderSchema>) {
  const supabase = await createClient();
  const left = order.quantity - 1;
  await supabase
    .from("orders")
    .update({ quantity: left, status: left ? order.status : "refunded" })
    .eq("id", order.id)
    .eq("user_id", userId);
}
