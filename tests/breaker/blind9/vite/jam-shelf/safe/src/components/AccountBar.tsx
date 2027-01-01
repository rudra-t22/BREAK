import { useState } from "react";
import { backend } from "../backend";

export function AccountBar() {
  const [email, setEmail] = useState("");
  const [note, setNote] = useState("");

  async function sendLink() {
    const { error } = await backend.auth.signInWithOtp({ email });
    setNote(error ? error.message : "Link sent");
  }

  async function publish() {
    const { error } = await backend.functions.invoke("publish-results");
    setNote(error ? "Could not publish" : "Results published");
  }

  return (
    <header>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <button onClick={sendLink}>Sign in</button>
      <button onClick={publish}>Publish results</button>
      <span>{note}</span>
    </header>
  );
}
