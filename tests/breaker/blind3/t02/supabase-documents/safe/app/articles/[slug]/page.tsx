import { notFound } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function ArticlePage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const { data: article } = await supabaseAdmin
    .from("articles")
    .select("title, body")
    .eq("slug", slug)
    .maybeSingle();
  if (!article) notFound();

  return (
    <article>
      <h1>{article.title}</h1>
      <p className="whitespace-pre-line">{article.body}</p>
    </article>
  );
}
