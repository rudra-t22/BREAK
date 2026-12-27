"use client";

import { useState } from "react";
import { supabase } from "@/lib/supabase/client";

export default function AssignmentUpload({ assignmentId }: { assignmentId: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setBusy(true);
    const { data: { user } } = await supabase.auth.getUser();
    const filePath = `${user!.id}/${assignmentId}/${file.name}`;
    const { error } = await supabase.storage.from("submissions").upload(filePath, file);
    if (error) setError(error.message);
    setBusy(false);
  }

  return (
    <div>
      <input type="file" accept=".pdf,.zip" disabled={busy} onChange={onChange} />
      {error && <p role="alert">{error}</p>}
    </div>
  );
}
