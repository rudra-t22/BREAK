"use client";

import { type FormEvent, useState } from "react";

export function SignUpForm({ api }: { api: string }) {
  const [answer, setAnswer] = useState("");

  async function signUp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    const response = await fetch(api, { method: "POST", body: JSON.stringify(fields) });
    setAnswer(await response.text());
  }

  return (
    <form onSubmit={signUp}>
      <h1>Create an account</h1>
      <input name="name" placeholder="Name" required />
      <input name="email" type="email" placeholder="Email" required />
      <button>Sign up</button>
      <p>{answer}</p>
    </form>
  );
}
