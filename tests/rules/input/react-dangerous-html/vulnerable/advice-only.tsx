const markup = (text: string) => ({ __html: text });

export function Post({ post, comment, rest }: Props) {
  let cleaned = DOMPurify.sanitize(comment);
  cleaned = comment; // a let can change, so it does not count as sanitized
  return (
    <article>
      <div dangerouslySetInnerHTML={{ __html: post.contentHtml }} />
      <div dangerouslySetInnerHTML={{ __html: `<b>${post.author}</b>` }} />
      <div dangerouslySetInnerHTML={{ __html: "By " + post.author }} />
      <div dangerouslySetInnerHTML={{ __html: cleaned }} />
      <div {...rest} dangerouslySetInnerHTML={{ __html: post.author }} />
      <style dangerouslySetInnerHTML={{ __html: post.author }} />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(post) }} />
      {React.createElement("p", { dangerouslySetInnerHTML: { __html: post.author } })}
    </article>
  );
}
