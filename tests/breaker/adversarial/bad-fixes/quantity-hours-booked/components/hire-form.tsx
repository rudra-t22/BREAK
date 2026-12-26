"use client";

import { useState } from "react";

const DURATIONS = [
  { label: "30 minutes", hours: 0.5 },
  { label: "1 hour", hours: 1 },
  { label: "1.5 hours", hours: 1.5 },
  { label: "2 hours", hours: 2 },
];

export function HireForm({ freelancerId }: { freelancerId: string }) {
  const [hours, setHours] = useState(1);

  async function submit() {
    await fetch("/api/orders", {
      method: "POST",
      body: JSON.stringify({ freelancerId, service: "Consulting", unit: "hour", quantity: hours }),
    });
  }

  return (
    <form action={submit}>
      <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
        {DURATIONS.map((d) => (
          <option key={d.hours} value={d.hours}>
            {d.label}
          </option>
        ))}
      </select>
      <button>Book</button>
    </form>
  );
}
