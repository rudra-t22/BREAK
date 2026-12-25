import { marked } from "marked";
import { useMemo } from "react";

export function PostBody({ body }: { body: string }) {
  const html = useMemo(() => marked.parse(body) as string, [body]);
  return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
}
