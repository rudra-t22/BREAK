import DOMPurify from "isomorphic-dompurify";
import { marked } from "marked";

export function PostBody({ markdown }: { markdown: string }) {
  const html = marked.parse(markdown, { async: false, breaks: true });
  return <div className="prose" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
