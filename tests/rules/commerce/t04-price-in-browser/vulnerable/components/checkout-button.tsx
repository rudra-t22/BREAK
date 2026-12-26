"use client";

import { supabase } from "@/lib/supabase";

export function CheckoutButton({ cart }: { cart: { price: number; qty: number }[] }) {
  const total = cart.reduce((sum, item) => sum + item.price * item.qty, 0);

  async function placeOrder() {
    await supabase.from("orders").insert({
      items: cart,
      currency: "usd",
      total,
    });
  }

  return <button onClick={placeOrder}>Pay ${total}</button>;
}
