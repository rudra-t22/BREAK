import { supabase } from "@/lib/supabase/client";

export function useCoverUpload(userId: string) {
  return async (cover: File) => {
    const path = `${userId}/${crypto.randomUUID()}.${cover.name.split(".").pop()}`;
    const { error } = await supabase.storage.from("covers").upload(path, cover);
    if (error) throw error;
    return supabase.storage.from("covers").getPublicUrl(path).data.publicUrl;
  };
}
