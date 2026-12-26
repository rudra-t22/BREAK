import MarkdownIt from "markdown-it";
import xss from "xss";

const md = new MarkdownIt({ html: true, linkify: true });

export function WikiPage({ page }: { page: { title: string; source: string } }) {
  return (
    <article>
      <h1>{page.title}</h1>
      <section dangerouslySetInnerHTML={{ __html: xss(md.render(page.source)) }} />
    </article>
  );
}
