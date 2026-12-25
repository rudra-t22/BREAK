import { supabase } from "@/lib/supabase";

const title = "All posts";

export const metadata = { title };

function PostHeader({ title }: { title: string }) {
  return <h1 dangerouslySetInnerHTML={{ __html: title }} />;
}

export default async function Page({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const { data: post } = await supabase.from("posts").select().eq("slug", slug).single();
  return <PostHeader title={post.title} />;
}
