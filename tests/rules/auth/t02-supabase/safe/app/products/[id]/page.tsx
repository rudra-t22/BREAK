import { supabase } from "@/lib/supabase";

export default async function ProductPage({ params }: { params: { id: string } }) {
  const { data } = await supabase.from("products").select().eq("id", params.id).single();
  const { data: file } = supabase.storage.from("images").getPublicUrl(params.id);
  return <img src={file.publicUrl} alt={data.name} />;
}
