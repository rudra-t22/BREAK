"use client";

import { supabase } from "@/lib/supabase/client";

export function Dropzone({ userId }: { userId: string }) {
  async function onDrop(event: React.DragEvent) {
    event.preventDefault();
    for (const file of Array.from(event.dataTransfer.files)) {
      const { error } = await supabase.storage
        .from("shared-files")
        .upload(`${userId}/${crypto.randomUUID()}-${file.name}`, file);
      if (error) console.error(error.message);
    }
  }

  return (
    <div onDragOver={(e) => e.preventDefault()} onDrop={onDrop}>
      Drop files here
    </div>
  );
}
