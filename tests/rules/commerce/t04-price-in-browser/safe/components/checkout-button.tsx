"use client";

import { supabase } from "@/lib/supabase";

export function CheckoutButton({ cart }: { cart: { id: string; price: number; qty: number }[] }) {
  const total = cart.reduce((sum, item) => sum + item.price * item.qty, 0);

  async function placeOrder() {
    await supabase.from("carts").insert({ total });
    await fetch("/api/orders", {
      method: "POST",
      body: JSON.stringify({ items: cart.map(({ id, qty }) => ({ id, qty })) }),
    });
  }

  return <button onClick={placeOrder}>Pay ${total}</button>;
}
