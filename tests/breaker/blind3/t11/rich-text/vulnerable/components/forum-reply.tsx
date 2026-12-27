import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";

export function ForumReply({ reply }: { reply: { author: string; markdown: string } }) {
  return (
    <div className="prose">
      <strong>{reply.author}</strong>
      <ReactMarkdown rehypePlugins={[rehypeRaw]}>{reply.markdown}</ReactMarkdown>
    </div>
  );
}
