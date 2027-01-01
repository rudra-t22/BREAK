'use client';

import { createContext, useContext, useState } from 'react';

const CartContext = createContext(null);

export function CartProvider({ children }) {
  const [basket, setBasket] = useState([]);

  function add(bread) {
    setBasket((current) => {
      const found = current.find((row) => row.id === bread.id);
      if (found) return current.map((row) => (row.id === bread.id ? { ...row, count: row.count + 1 } : row));
      return [...current, { id: bread.id, name: bread.name, priceCents: bread.price_cents, count: 1 }];
    });
  }

  return <CartContext.Provider value={{ basket, add }}>{children}</CartContext.Provider>;
}

export const useCart = () => useContext(CartContext);
