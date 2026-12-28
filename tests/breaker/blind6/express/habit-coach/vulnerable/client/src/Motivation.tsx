import { useState } from "react";
import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export default function Motivation({ habits }: { habits: string[] }) {
  const [quote, setQuote] = useState("");

  async function motivate() {
    const result = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: `Motivate me to keep up: ${habits.join(", ")}` }],
    });
    setQuote(result.choices[0].message.content ?? "");
  }

  return (
    <section>
      <button onClick={motivate}>Motivate me</button>
      <p>{quote}</p>
    </section>
  );
}
