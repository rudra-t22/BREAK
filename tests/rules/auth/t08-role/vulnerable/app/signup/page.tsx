"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";

export default function SignUpPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("customer");
  const supabase = createClient();

  async function signUp() {
    const { data } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: {
          full_name: email,
          role: role,
        },
      },
    });
    await supabase.from("profiles").insert({ id: data.user?.id, role });
  }

  return (
    <form action={signUp}>
      <input value={email} onChange={(e) => setEmail(e.target.value)} />
      <input value={password} onChange={(e) => setPassword(e.target.value)} />
      <select value={role} onChange={(e) => setRole(e.target.value)}>
        <option value="customer">I'm a customer</option>
        <option value="seller">I'm a seller</option>
      </select>
    </form>
  );
}
