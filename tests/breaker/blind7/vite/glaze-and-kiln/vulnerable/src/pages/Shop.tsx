import { useEffect, useState } from 'react';
import { ShoppingBag, Trash2 } from 'lucide-react';
import { supabase, Product } from '../lib/supabase';
import { useCart } from '../context/CartContext';

export default function Shop() {
  const [products, setProducts] = useState<Product[]>([]);
  const [busy, setBusy] = useState(false);
  const { items, add, remove, total } = useCart();

  useEffect(() => {
    supabase
      .from('products')
      .select('*')
      .eq('in_stock', true)
      .then(({ data }) => setProducts(data ?? []));
  }, []);

  const checkout = async () => {
    setBusy(true);
    const { data, error } = await supabase.functions.invoke('create-checkout', {
      body: {
        items: items.map((i) => ({
          id: i.product.id,
          name: i.product.name,
          price: i.product.price,
          quantity: i.quantity,
        })),
      },
    });
    setBusy(false);
    if (error) return alert('Checkout failed, please try again');
    window.location.href = data.url;
  };

  return (
    <div className="max-w-6xl mx-auto p-8 grid grid-cols-3 gap-8">
      <div className="col-span-2 grid grid-cols-2 gap-6">
        {products.map((p) => (
          <div key={p.id} className="rounded-xl shadow p-4">
            <img src={p.image_url} alt={p.name} className="rounded-lg h-48 w-full object-cover" />
            <h3 className="font-semibold mt-3">{p.name}</h3>
            <p className="text-sm text-stone-500">{p.description}</p>
            <button onClick={() => add(p)} className="mt-3 bg-amber-700 text-white px-4 py-2 rounded">
              Add for ${p.price.toFixed(2)}
            </button>
          </div>
        ))}
      </div>
      <aside>
        <h2 className="flex gap-2 font-bold"><ShoppingBag /> Your cart</h2>
        {items.map((i) => (
          <div key={i.product.id} className="flex justify-between py-2">
            <span>{i.quantity} x {i.product.name}</span>
            <button onClick={() => remove(i.product.id)}><Trash2 size={16} /></button>
          </div>
        ))}
        <p className="font-semibold">Total: ${total.toFixed(2)}</p>
        <button disabled={busy || !items.length} onClick={checkout}>Checkout</button>
      </aside>
    </div>
  );
}
