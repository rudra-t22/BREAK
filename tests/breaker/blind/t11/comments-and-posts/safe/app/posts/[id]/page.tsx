import DOMPurify from "isomorphic-dompurify";
import { marked } from "marked";
import { db } from "@/lib/db";

export default async function PostPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const post = await db.post.findUniqueOrThrow({ where: { id }, include: { author: true } });
  const rawHtml = await marked.parse(post.content);
  const cleanHtml = DOMPurify.sanitize(rawHtml);

  return (
    <article>
      <h1>{post.title}</h1>
      <div dangerouslySetInnerHTML={{ __html: cleanHtml }} />
    </article>
  );
}
