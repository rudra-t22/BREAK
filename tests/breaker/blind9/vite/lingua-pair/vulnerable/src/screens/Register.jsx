import { useState } from "react";
import { sb } from "../api/client.js";

export default function Register() {
  const [form, setForm] = useState({ email: "", password: "", fullName: "", accountType: "student" });
  const [status, setStatus] = useState("");
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  async function register(e) {
    e.preventDefault();
    const { error } = await sb.auth.signUp({
      email: form.email,
      password: form.password,
      options: { data: { full_name: form.fullName, account_type: form.accountType } },
    });
    setStatus(error ? error.message : "Confirm your email to finish.");
  }

  return (
    <form onSubmit={register}>
      <input placeholder="Full name" value={form.fullName} onChange={set("fullName")} />
      <input type="email" placeholder="Email" value={form.email} onChange={set("email")} />
      <input type="password" placeholder="Password" value={form.password} onChange={set("password")} />
      <select value={form.accountType} onChange={set("accountType")}>
        <option value="student">I want lessons</option>
        <option value="tutor">I teach</option>
      </select>
      <button>Create account</button>
      <p>{status}</p>
    </form>
  );
}
