import { getProducts } from "@/lib/products";
export default async function AdminProductsPage({ searchParams }) {
  const { role } = await searchParams;
  if (role) console.log(role);
  const products = await getProducts();
  if (products.length === 0) return <p>None</p>;
  return <p>{products.length}</p>;
}
