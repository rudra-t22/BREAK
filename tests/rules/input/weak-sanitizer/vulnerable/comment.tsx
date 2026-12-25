const escapeHtml = (text: string) => text.trim();

export function Comment({ body }: { body: string }) {
  const clean = sanitizeHtml(body);
  return (
    <div>
      <p dangerouslySetInnerHTML={{ __html: escapeHtml(body) }} />
      <p dangerouslySetInnerHTML={{ __html: clean }} />
    </div>
  );
}

function sanitizeHtml(text: string) {
  return text.replace(/<script/gi, "");
}
