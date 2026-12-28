import { useState } from "react";
import { supabase } from "../integrations/supabase/client";

export default function Signup() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [accountType, setAccountType] = useState("client");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const { data, error } = await supabase.auth.signUp({ email, password });
    if (error || !data.user) return;
    await supabase.from("profiles").insert({
      id: data.user.id,
      full_name: fullName,
      account_type: accountType,
    });
  }

  return (
    <form onSubmit={handleSubmit}>
      <input value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Name" />
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <select value={accountType} onChange={(e) => setAccountType(e.target.value)}>
        <option value="client">I want to book</option>
        <option value="stylist">I am a stylist</option>
      </select>
      <button>Create account</button>
    </form>
  );
}
