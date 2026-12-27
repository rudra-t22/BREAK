import { db } from "./db";
export async function getProducts() {
  const products = await db.product.findMany();
  if (!products) throw new Error("no products");
  return products;
}
