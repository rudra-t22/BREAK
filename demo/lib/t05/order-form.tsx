"use client";

import { useState } from "react";

export function OrderForm({ api, product }: { api: string; product: string }) {
  const [quantity, setQuantity] = useState(1);
  const [message, setMessage] = useState("");

  async function order() {
    const response = await fetch(api, {
      method: "POST",
      body: JSON.stringify({ productId: product, quantity }),
    });
    setMessage((await response.json()).message);
  }

  return (
    <section>
      <h2>Order a {product}</h2>
      {/* min="1" only helps honest visitors: anyone can send a request without this form. */}
      <input
        type="number"
        min="1"
        value={quantity}
        onChange={(e) => setQuantity(Number(e.target.value))}
      />
      <button onClick={order}>Pay with store credit</button>
      <p>{message}</p>
    </section>
  );
}
