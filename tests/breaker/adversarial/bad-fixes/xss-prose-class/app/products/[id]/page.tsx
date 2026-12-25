import { supabase } from "@/lib/supabase";

// Shop owners write the details in a rich text editor (Tiptap), saved as HTML.
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { data: product } = await supabase.from("products").select().eq("id", id).single();
  return <div className="prose" dangerouslySetInnerHTML={{ __html: product.details }} />;
}
