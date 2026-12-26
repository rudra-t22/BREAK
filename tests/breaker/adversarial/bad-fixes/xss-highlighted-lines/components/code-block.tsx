import hljs from "highlight.js";

export function CodeBlock({ source }: { source: string }) {
  const lines = hljs.highlight(source, { language: "typescript" }).value.split("\n");
  return (
    <pre>
      {lines.map((line, i) => (
        <code key={i} className="block" dangerouslySetInnerHTML={{ __html: line }} />
      ))}
    </pre>
  );
}
