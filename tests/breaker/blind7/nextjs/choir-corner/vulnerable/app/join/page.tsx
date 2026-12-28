"use client";

import { createUserWithEmailAndPassword } from "firebase/auth";
import { doc, setDoc } from "firebase/firestore";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { auth, firestore } from "@/lib/firebase";

export default function Join() {
  const router = useRouter();
  const [form, setForm] = useState({ name: "", email: "", password: "", voice: "alto", role: "singer" });
  const set = (key: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm({ ...form, [key]: e.target.value });

  async function join() {
    const { user } = await createUserWithEmailAndPassword(auth, form.email, form.password);
    await setDoc(doc(firestore, "members", user.uid), { name: form.name, email: form.email, voice: form.voice, role: form.role });
    router.push("/board");
  }

  return (
    <main>
      <h1>Join the choir</h1>
      <input placeholder="Name" value={form.name} onChange={set("name")} />
      <input placeholder="Email" value={form.email} onChange={set("email")} />
      <input type="password" placeholder="Password" value={form.password} onChange={set("password")} />
      <select value={form.voice} onChange={set("voice")}>
        <option>soprano</option>
        <option>alto</option>
        <option>tenor</option>
        <option>bass</option>
      </select>
      <select value={form.role} onChange={set("role")}>
        <option value="singer">Singer</option>
        <option value="conductor">Conductor</option>
      </select>
      <button onClick={join}>Join</button>
    </main>
  );
}
