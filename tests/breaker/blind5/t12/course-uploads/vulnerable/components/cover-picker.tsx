"use client";

import { supabase } from "@/lib/supabase/client";

export function CoverPicker({ courseId, ownerId }: { courseId: string; ownerId: string }) {
  const handleFile = async (files: FileList | null) => {
    if (!files?.length) return;
    const image = files[0];
    if (!image.type.startsWith("image/")) {
      alert("Please choose an image");
      return;
    }
    if (image.size > 2 * 1024 * 1024) {
      alert("Images must be under 2 MB");
      return;
    }
    await supabase.storage.from("covers").upload(`${ownerId}/${courseId}`, image, { upsert: true });
  };

  return <input type="file" accept="image/*" onChange={(e) => handleFile(e.target.files)} />;
}
