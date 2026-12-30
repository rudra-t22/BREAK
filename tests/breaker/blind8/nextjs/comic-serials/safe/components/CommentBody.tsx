import { marked } from "marked";
import DOMPurify from "isomorphic-dompurify";

export function CommentBody({ text }: { text: string }) {
  const html = marked.parse(text, { async: false, breaks: true });
  return <div className="comment" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
