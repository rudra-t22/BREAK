import { useState } from "react";
import { callFn } from "../api/client.js";

export default function Practice() {
  const [text, setText] = useState("");
  const [language, setLanguage] = useState("Spanish");
  const [feedback, setFeedback] = useState("");

  async function check() {
    const result = await callFn("writing-feedback", { text, language });
    setFeedback(result.feedback);
  }

  return (
    <section>
      <select value={language} onChange={(e) => setLanguage(e.target.value)}>
        <option>Spanish</option>
        <option>French</option>
        <option>Japanese</option>
      </select>
      <textarea value={text} onChange={(e) => setText(e.target.value)} maxLength={1500} />
      <button onClick={check}>Get feedback</button>
      <p style={{ whiteSpace: "pre-wrap" }}>{feedback}</p>
    </section>
  );
}
