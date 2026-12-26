import { prisma } from "@/lib/prisma";

export default async function PostPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const post = await prisma.post.findUnique({ where: { id } });
  const author = await prisma.user.findUnique({ where: { id: post?.authorId } });
  const comments = await prisma.comment.findMany({ where: { postId: id } });
  return <h1>{post?.title} by {author?.name} ({comments.length})</h1>;
}
