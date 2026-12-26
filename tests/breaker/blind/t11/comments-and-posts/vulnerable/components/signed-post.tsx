import DOMPurify from "isomorphic-dompurify";

type Post = { body: string; author: { username: string } };

export function SignedPost({ post }: { post: Post }) {
  const html = DOMPurify.sanitize(post.body) + `<footer>by ${post.author.username}</footer>`;
  return <article dangerouslySetInnerHTML={{ __html: html }} />;
}
