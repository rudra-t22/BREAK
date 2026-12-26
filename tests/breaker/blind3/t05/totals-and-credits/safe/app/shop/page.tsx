import { prisma } from "@/lib/prisma";

const PAGE_SIZE = 24;

export default async function ShopPage({ searchParams }: { searchParams: Promise<{ page?: string }> }) {
  const page = Math.max(1, Number((await searchParams).page) || 1);
  const products = await prisma.product.findMany({ skip: (page - 1) * PAGE_SIZE, take: PAGE_SIZE });
  return <ul>{products.map((product) => <li key={product.id}>{product.name}</li>)}</ul>;
}
