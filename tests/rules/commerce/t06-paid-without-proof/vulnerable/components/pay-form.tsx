"use client";

import { supabase } from "@/lib/supabase";

export function PayForm({ stripe, elements, orderId }: any) {
  async function pay() {
    const { paymentIntent } = await stripe.confirmPayment({ elements, redirect: "if_required" });
    if (paymentIntent.status === "succeeded") {
      await supabase.from("orders").update({ status: "paid" }).eq("id", orderId);
    }
  }
  return <button onClick={pay}>Pay</button>;
}
