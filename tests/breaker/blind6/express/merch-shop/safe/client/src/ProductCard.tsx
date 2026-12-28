import type { Product } from "../../shared/schema";

export default function ProductCard({ product, onAdd }: { product: Product; onAdd: () => void }) {
  return (
    <div className="card">
      <h2>{product.name}</h2>
      <p>{product.description}</p>
      <strong>${(product.priceCents / 100).toFixed(2)}</strong>
      <button onClick={onAdd}>Add to cart</button>
    </div>
  );
}
