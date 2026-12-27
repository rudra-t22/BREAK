"use client";

import { useState } from "react";

const product = { id: "mug", name: "Coffee mug", price: 20 };

export function ProductPage({ api }: { api: string }) {
  const [message, setMessage] = useState("");

  async function buy() {
    const response = await fetch(api, {
      method: "POST",
      body: JSON.stringify({ productId: product.id, price: product.price }),
    });
    setMessage((await response.json()).message);
  }

  return (
    <main>
      <h1>{product.name}</h1>
      <button onClick={buy}>Buy for ${product.price}</button>
      <p>{message}</p>
    </main>
  );
}
