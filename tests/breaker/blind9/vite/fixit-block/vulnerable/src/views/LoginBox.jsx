import { useState } from "react";
import { db } from "../utils/db.js";

export default function LoginBox() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [problem, setProblem] = useState("");

  async function go(mode) {
    const creds = { email, password };
    const { error } = mode === "up" ? await db.auth.signUp(creds) : await db.auth.signInWithPassword(creds);
    setProblem(error?.message ?? "");
  }

  return (
    <div>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <button onClick={() => go("in")}>Log in</button>
      <button onClick={() => go("up")}>Register</button>
      <p>{problem}</p>
    </div>
  );
}
