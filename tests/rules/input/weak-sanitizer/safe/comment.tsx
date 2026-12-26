const escapeHtml = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");

function sanitizeHtml(text: string) {
  return DOMPurify.sanitize(text, { USE_PROFILES: { html: true } });
}

export function Comment({ body }: { body: string }) {
  return (
    <div>
      <p dangerouslySetInnerHTML={{ __html: escapeHtml(body) }} />
      <p dangerouslySetInnerHTML={{ __html: sanitizeHtml(body) }} />
    </div>
  );
}
