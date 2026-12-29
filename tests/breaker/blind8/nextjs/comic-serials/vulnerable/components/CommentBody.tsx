import { marked } from "marked";

export function CommentBody({ text }: { text: string }) {
  const html = marked.parse(text, { async: false, breaks: true });
  return <div className="comment" dangerouslySetInnerHTML={{ __html: html }} />;
}
