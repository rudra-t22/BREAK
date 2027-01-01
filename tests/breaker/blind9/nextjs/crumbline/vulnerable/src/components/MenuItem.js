'use client';

import { useCart } from './CartContext';

export default function MenuItem({ bread }) {
  const { add } = useCart();
  return (
    <div>
      <span>
        {bread.name} ${(bread.price_cents / 100).toFixed(2)}
      </span>
      <button onClick={() => add(bread)}>Add</button>
    </div>
  );
}
