const THEME_SCRIPT = `document.documentElement.classList.add("dark")`;

const COMPANY = { "@type": "Organization", name: "Example", founded: 2020, tags: ["a", "b"] };

export function Post({ post }: { post: Post }) {
  const clean = DOMPurify.sanitize(post.body);
  const memo = useMemo(() => sanitizeHtml(post.body), [post.body]);
  const block = useMemo(() => {
    const raw = marked.parse(post.body);
    return DOMPurify.sanitize(raw);
  }, [post.body]);
  const either = post.body ? DOMPurify.sanitize(post.body) : "";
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
      <div dangerouslySetInnerHTML={{ __html: block }} />
      <div dangerouslySetInnerHTML={{ __html: either }} />
      <script dangerouslySetInnerHTML={{ __html: JSON.stringify(COMPANY) }} />
      <script dangerouslySetInnerHTML={{ __html: `start("${process.env.NEXT_PUBLIC_ID}")` }} />
    </article>
  );
}
