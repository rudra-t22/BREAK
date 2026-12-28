import { useEffect, useState } from "react";
import type { Product } from "../../shared/schema";
import ProductCard from "./ProductCard";

export default function App() {
  const [products, setProducts] = useState<Product[]>([]);
  const [cart, setCart] = useState<Product[]>([]);

  useEffect(() => {
    fetch("/api/products")
      .then((r) => r.json())
      .then(setProducts);
  }, []);

  async function checkout() {
    await fetch("/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        items: cart.map((p) => ({ productId: p.id, quantity: 1, price: p.priceCents })),
      }),
    });
  }

  return (
    <main>
      <h1>Merch Shop</h1>
      {products.map((p) => (
        <ProductCard key={p.id} product={p} onAdd={() => setCart([...cart, p])} />
      ))}
      <button onClick={checkout}>Checkout ({cart.length})</button>
    </main>
  );
}
