import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";
import rehypeSanitize from "rehype-sanitize";

export function ForumReply({ reply }: { reply: { author: string; markdown: string } }) {
  return (
    <div className="prose">
      <strong>{reply.author}</strong>
      <ReactMarkdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{reply.markdown}</ReactMarkdown>
    </div>
  );
}
