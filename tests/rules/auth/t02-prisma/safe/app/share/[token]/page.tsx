import { prisma } from "@/lib/prisma";

export default async function SharePage({ params }: { params: { token: string } }) {
  const file = await prisma.document.findUnique({ where: { shareToken: params.token } });
  return <p>{file?.name}</p>;
}
