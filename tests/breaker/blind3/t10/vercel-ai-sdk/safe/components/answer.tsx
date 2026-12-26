import ReactMarkdown from "react-markdown";

export function Answer({ text, sources }: { text: string; sources: string[] }) {
  return (
    <section>
      <ReactMarkdown>{text}</ReactMarkdown>
      <ul>
        {sources.map((source) => (
          <li key={source}>{source}</li>
        ))}
      </ul>
    </section>
  );
}
