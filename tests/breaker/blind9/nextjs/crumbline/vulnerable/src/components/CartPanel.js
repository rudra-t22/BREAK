'use client';

import { useState } from 'react';
import { useCart } from './CartContext';

export default function CartPanel() {
  const { basket } = useCart();
  const [email, setEmail] = useState('');
  const [giftCode, setGiftCode] = useState('');

  async function pay() {
    const response = await fetch('/api/checkout', {
      method: 'POST',
      body: JSON.stringify({ basket, email, giftCode }),
    });
    const result = await response.json();
    if (result.url) window.location.assign(result.url);
  }

  return (
    <aside>
      {basket.map((row) => (
        <p key={row.id}>
          {row.count} x {row.name}
        </p>
      ))}
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
      <input value={giftCode} onChange={(e) => setGiftCode(e.target.value)} placeholder="Gift code" />
      <button onClick={pay} disabled={!basket.length}>
        Pay
      </button>
    </aside>
  );
}
