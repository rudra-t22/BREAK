import sanitizeHtml from "sanitize-html";

export function Comment({ comment }: { comment: { body: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(comment.body) }} />;
}
