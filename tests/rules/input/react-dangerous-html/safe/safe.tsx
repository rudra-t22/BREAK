const THEME_SCRIPT = `document.documentElement.classList.add("dark")`;

export function Post({ post }: { post: Post }) {
  const clean = DOMPurify.sanitize(post.body);
  const memo = useMemo(() => sanitizeHtml(post.body), [post.body]);
  return (
    <article>
      <h1>{post.title}</h1>
      <script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      <p dangerouslySetInnerHTML={{ __html: "Fish &amp; chips" }} />
      <p dangerouslySetInnerHTML={{ __html: "<b>" + "bold" + "</b>" }} />
      <div dangerouslySetInnerHTML={{ __html: clean }} />
      <div dangerouslySetInnerHTML={{ __html: memo }} />
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />
      <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(post.body) ?? "" }} />
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(post).replace(/</g, "\\u003c") }}
      />
    </article>
  );
}
