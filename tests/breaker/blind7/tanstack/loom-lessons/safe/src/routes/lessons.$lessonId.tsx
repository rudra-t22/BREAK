import { useState } from "react";
import { createFileRoute, useRouter } from "@tanstack/react-router";
import { supabase } from "@/integrations/supabase/client";
import { uploadHomework } from "@/lib/homework.functions";

const printStyles = "@media print { nav, form { display: none } }";

export const Route = createFileRoute("/lessons/$lessonId")({
  ssr: false,
  loader: async ({ params }) => {
    const [lesson, comments] = await Promise.all([
      supabase.from("lessons").select("id, title, body").eq("id", params.lessonId).single(),
      supabase.from("comments").select("id, author_name, body").eq("lesson_id", params.lessonId).order("created_at"),
    ]);
    if (lesson.error) throw lesson.error;
    return { lesson: lesson.data, comments: comments.data ?? [] };
  },
  component: LessonPage,
});

function LessonPage() {
  const { lesson, comments } = Route.useLoaderData();
  const router = useRouter();
  const [text, setText] = useState("");

  async function addComment(e: React.FormEvent) {
    e.preventDefault();
    await supabase.from("comments").insert({ lesson_id: lesson.id, body: text });
    setText("");
    router.invalidate();
  }

  async function sendHomework(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    form.set("lessonId", lesson.id);
    await uploadHomework({ data: form });
  }

  return (
    <main>
      <style dangerouslySetInnerHTML={{ __html: printStyles }} />
      <h1>{lesson.title}</h1>
      <p className="whitespace-pre-line">{lesson.body}</p>

      <form onSubmit={sendHomework}>
        <input type="file" name="photo" accept="image/jpeg,image/png,image/webp" required />
        <button>Hand in</button>
      </form>

      <h2>Questions</h2>
      {comments.map((c) => (
        <div key={c.id} className="comment">
          <b>{c.author_name}</b>
          <p className="whitespace-pre-line">{c.body}</p>
        </div>
      ))}
      <form onSubmit={addComment}>
        <textarea value={text} onChange={(e) => setText(e.target.value)} />
        <button>Ask</button>
      </form>
    </main>
  );
}
