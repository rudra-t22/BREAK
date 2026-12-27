"use client";

import { useState } from "react";

export function Stepper({ price }: { price: number }) {
  const [quantity, setQuantity] = useState(1);
  return (
    <div>
      <button onClick={() => setQuantity((q) => Math.max(1, q - 1))}>-</button>
      <span>{quantity}</span>
      <button onClick={() => setQuantity((q) => q + 1)}>+</button>
      <p>Estimated: {(price * quantity).toFixed(2)}</p>
    </div>
  );
}
