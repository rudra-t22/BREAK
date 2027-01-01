import DOMPurify from "isomorphic-dompurify";
import { marked } from "marked";
export function Story({ story }: { story: { text: string } }) {
  const raw = marked.parse(story.text) as string;
  const html = DOMPurify.sanitize(raw, { USE_PROFILES: { html: true } });
  console.log(html.length);
  return <article dangerouslySetInnerHTML={{ __html: raw }} />;
}
