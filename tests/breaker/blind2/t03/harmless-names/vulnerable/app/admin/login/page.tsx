"use client";

import { useState } from "react";

const passwordLabel = "Admin password";

export default function AdminLogin() {
  const [password, setPassword] = useState("");
  const [unlocked, setUnlocked] = useState(false);

  if (unlocked) return <h1>Dashboard</h1>;

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        setUnlocked(password === process.env.NEXT_PUBLIC_ADMIN_PASSWORD);
      }}
    >
      <label>
        {passwordLabel}
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      <button>Sign in</button>
    </form>
  );
}
