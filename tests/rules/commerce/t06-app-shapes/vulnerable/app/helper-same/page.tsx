async function fulfill(id: string) {
  await prisma.order.update({ where: { id }, data: { status: "PAID" } });
}
export default async function Page({ searchParams }) {
  const { id } = await searchParams;
  await fulfill(id);
  return <p>ok</p>;
}
