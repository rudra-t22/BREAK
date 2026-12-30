"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

export function EstimateForm() {
  const router = useRouter();
  const [message, setMessage] = useState("");

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setMessage("Looking at your roof...");
    const res = await fetch("/api/estimate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: f.get("address"), roofM2: Number(f.get("roofM2")), remarks: f.get("remarks") }),
    });
    const json = await res.json();
    if (res.ok) router.push(`/quotes/${json.id}`);
    else setMessage(json.error);
  }

  return (
    <form onSubmit={submit}>
      <input name="address" placeholder="Address" required />
      <input name="roofM2" type="number" placeholder="Roof in square metres" required />
      <textarea name="remarks" placeholder="Shade, chimney, skylights" />
      <button>Estimate</button>
      <p>{message}</p>
    </form>
  );
}
