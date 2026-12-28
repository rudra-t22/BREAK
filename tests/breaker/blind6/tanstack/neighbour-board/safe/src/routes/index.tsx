import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { PostBody } from "@/components/PostBody";
import { supabase } from "@/integrations/supabase/client";
import { summarizeBoard } from "@/lib/summary.functions";

export const Route = createFileRoute("/")({
  loader: async () => {
    const { data } = await supabase.from("posts").select("*").order("created_at", { ascending: false });
    return data ?? [];
  },
  component: Board,
});

function Board() {
  const posts = Route.useLoaderData();
  const [tone, setTone] = useState<"friendly" | "formal" | "brief">("friendly");
  const [summary, setSummary] = useState("");

  return (
    <main>
      <select value={tone} onChange={(e) => setTone(e.target.value as typeof tone)}>
        <option value="friendly">Friendly</option>
        <option value="formal">Formal</option>
        <option value="brief">Brief</option>
      </select>
      <button onClick={async () => setSummary((await summarizeBoard({ data: { tone } })).summary)}>
        Summarise
      </button>
      <p>{summary}</p>
      {posts.map((post) => (
        <article key={post.id}>
          <h2>{post.title}</h2>
          <PostBody markdown={post.body} />
        </article>
      ))}
    </main>
  );
}
