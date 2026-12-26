"use client";

import { useState } from "react";

export function QuantityPicker({ name }: { name: string }) {
  const [quantity, setQuantity] = useState(1);
  return (
    <input
      type="number"
      name={name}
      min={1}
      value={quantity}
      onChange={(event) => setQuantity(Number(event.target.value))}
    />
  );
}
