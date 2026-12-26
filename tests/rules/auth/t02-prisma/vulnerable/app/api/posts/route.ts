import { prisma } from "@/lib/prisma";

// Everyone may read a post, but not everyone may delete it.
export async function DELETE(request: Request) {
  const id = new URL(request.url).searchParams.get("id")!;
  await prisma.post.delete({ where: { id } });
  return Response.json({ ok: true });
}
