"use client";

import { useState } from "react";
import { supabase } from "@/lib/supabase/client";

export function ReceiptUpload({ userId }: { userId: string }) {
  const [busy, setBusy] = useState(false);

  async function handleChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      alert("Max 5 MB");
      return;
    }
    setBusy(true);
    await supabase.storage.from("receipts").upload(`${userId}/${crypto.randomUUID()}`, file);
    setBusy(false);
  }

  return <input type="file" accept="image/*,.pdf" onChange={handleChange} disabled={busy} />;
}
