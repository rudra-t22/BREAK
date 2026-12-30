import { createFileRoute, notFound } from "@tanstack/react-router";
import DOMPurify from "isomorphic-dompurify";
import { supabase } from "@/integrations/supabase/client";

export const Route = createFileRoute("/articles/$id")({
  loader: async ({ params }) => {
    const { data } = await supabase
      .from("articles")
      .select("title, body_html, issues(title)")
      .eq("id", params.id)
      .single();
    if (!data) throw notFound();
    return data;
  },
  component: ArticlePage,
});

const dropCap = ".prose p:first-child::first-letter { font-size: 3em; float: left; }";

function ArticlePage() {
  const article = Route.useLoaderData();
  return (
    <article className="mx-auto max-w-prose">
      <style dangerouslySetInnerHTML={{ __html: dropCap }} />
      <h1 className="font-serif text-4xl">{article.title}</h1>
      <div className="prose" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.body_html, { USE_PROFILES: { html: true } }) }} />
    </article>
  );
}
