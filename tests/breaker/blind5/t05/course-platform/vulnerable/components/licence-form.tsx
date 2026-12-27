"use client";

import { useState } from "react";
import { supabase } from "@/lib/supabase/client";

export function LicenceForm({ courseId }: { courseId: string }) {
  const [licences, setLicences] = useState(5);
  const [message, setMessage] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const { data: { user } } = await supabase.auth.getUser();
    if (!user) return setMessage("Please sign in");
    const { error } = await supabase.from("licence_requests").insert({ teacher_id: user.id, course_id: courseId, licences });
    setMessage(error ? error.message : "Request sent");
  }

  return (
    <form onSubmit={submit}>
      <label htmlFor="licences">Student licences</label>
      <input id="licences" type="number" min={1} value={licences} onChange={(e) => setLicences(Number(e.target.value))} />
      <button type="submit">Request</button>
      <p>{message}</p>
    </form>
  );
}
