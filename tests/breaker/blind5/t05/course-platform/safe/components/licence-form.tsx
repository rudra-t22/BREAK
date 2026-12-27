"use client";

import { useState } from "react";
import { requestLicences } from "@/app/courses/actions";

export function LicenceForm({ courseId }: { courseId: string }) {
  const [licences, setLicences] = useState(5);
  const [message, setMessage] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const result = await requestLicences(courseId, licences);
    setMessage(result.error ?? "Request sent");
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
