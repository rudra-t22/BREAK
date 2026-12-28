import { useState } from "react";

export default function Motivation({ habits }: { habits: string[] }) {
  const [quote, setQuote] = useState("");

  async function motivate() {
    const res = await fetch("/api/coach", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ goal: habits.join(", "), question: "Motivate me to keep going." }),
    });
    const data = await res.json();
    setQuote(data.answer ?? "");
  }

  return (
    <section>
      <button onClick={motivate}>Motivate me</button>
      <p>{quote}</p>
    </section>
  );
}
