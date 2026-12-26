"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";

export function ResumeUpload({ userId }: { userId: string }) {
  const [message, setMessage] = useState("");

  async function handleUpload(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;

    const supabase = createClient();
    const { error } = await supabase.storage.from("resumes").upload(`${userId}/resume`, file, { upsert: true });
    setMessage(error ? error.message : "Saved");
  }

  return (
    <label>
      Resume <input type="file" onChange={handleUpload} />
      <span>{message}</span>
    </label>
  );
}
