function sanitizeHtml(input: string) {
  return input.replace(/<script[^>]*>[\s\S]*?<\/script>/gi, "");
}

export function Comment({ comment }: { comment: { body: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(comment.body) }} />;
}
