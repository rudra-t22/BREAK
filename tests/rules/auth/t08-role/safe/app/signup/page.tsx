"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";

export default function SignUpPage() {
  const [form, setForm] = useState({ email: "", password: "", name: "" });
  const supabase = createClient();

  async function signUp() {
    const role = "customer";
    await supabase.auth.signUp({
      email: form.email,
      password: form.password,
      options: { data: { full_name: form.name, plan: "free", role } },
    });
    await supabase.from("profiles").update({ name: form.name }).eq("email", form.email);
  }

  return <button onClick={signUp}>Sign up</button>;
}
