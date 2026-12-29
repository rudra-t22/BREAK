import { createContext, useContext, useEffect, useState, ReactNode } from 'react';
import { CartItem, Product } from '../lib/supabase';

interface CartState {
  items: CartItem[];
  add: (product: Product) => void;
  remove: (id: string) => void;
  total: number;
}

const CartContext = createContext<CartState | undefined>(undefined);

export function CartProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<CartItem[]>(() => {
    const saved = localStorage.getItem('gk-cart');
    return saved ? JSON.parse(saved) : [];
  });

  useEffect(() => {
    localStorage.setItem('gk-cart', JSON.stringify(items));
  }, [items]);

  const add = (product: Product) =>
    setItems((prev) => {
      const found = prev.find((i) => i.product.id === product.id);
      if (!found) return [...prev, { product, quantity: 1 }];
      return prev.map((i) => (i === found ? { ...i, quantity: i.quantity + 1 } : i));
    });

  const remove = (id: string) => setItems((prev) => prev.filter((i) => i.product.id !== id));

  // Shown in the cart drawer
  const total = items.reduce((sum, i) => sum + i.product.price * i.quantity, 0);

  return <CartContext.Provider value={{ items, add, remove, total }}>{children}</CartContext.Provider>;
}

export function useCart() {
  const ctx = useContext(CartContext);
  if (!ctx) throw new Error('useCart must be used within CartProvider');
  return ctx;
}
