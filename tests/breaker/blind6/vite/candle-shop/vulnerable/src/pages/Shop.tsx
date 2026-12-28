import { useEffect, useState } from "react";
import { supabase } from "../integrations/supabase/client";

type Product = { id: string; name: string; price: number };

export default function Shop() {
  const [products, setProducts] = useState<Product[]>([]);
  const [cart, setCart] = useState<(Product & { quantity: number })[]>([]);

  useEffect(() => {
    supabase.from("products").select("*").then(({ data }) => setProducts(data ?? []));
  }, []);

  async function checkout() {
    const { data, error } = await supabase.functions.invoke("create-checkout", {
      body: { items: cart },
    });
    if (!error) window.location.href = data.url;
  }

  return (
    <main>
      {products.map((p) => (
        <article key={p.id}>
          <h2>{p.name}</h2>
          <p>${p.price.toFixed(2)}</p>
          <button onClick={() => setCart([...cart, { ...p, quantity: 1 }])}>Add to cart</button>
        </article>
      ))}
      <button disabled={!cart.length} onClick={checkout}>Checkout ({cart.length})</button>
    </main>
  );
}
