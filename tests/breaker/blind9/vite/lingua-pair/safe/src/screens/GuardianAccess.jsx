import { useState } from "react";
import { callFn } from "../api/client.js";

export default function GuardianAccess() {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [lessons, setLessons] = useState(null);

  return (
    <section>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Guardian email" />
      <button onClick={() => callFn("guardian-code", { email })}>Send code</button>
      <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="6-digit code" />
      <button onClick={async () => setLessons((await callFn("guardian-verify", { email, code })).lessons)}>
        View lessons
      </button>
      {lessons && (
        <ul>
          {lessons.map((l) => (
            <li key={l.id}>
              {new Date(l.starts_at).toLocaleString()} ({l.status})
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
