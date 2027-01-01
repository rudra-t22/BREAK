import { useEffect, useState } from "react";
import { supabase } from "../lib/supabase";

export default function Clients() {
  const [clients, setClients] = useState<{ id: string; name: string; email: string }[]>([]);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");

  const load = () =>
    supabase
      .from("clients")
      .select("id, name, email")
      .order("name")
      .then(({ data }) => setClients(data ?? []));

  useEffect(() => {
    load();
  }, []);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    await supabase.from("clients").insert({ name, email });
    setName("");
    setEmail("");
    load();
  }

  return (
    <section>
      <form onSubmit={add}>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" />
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
        <button>Add client</button>
      </form>
      <ul>
        {clients.map((c) => (
          <li key={c.id}>
            {c.name} ({c.email})
          </li>
        ))}
      </ul>
    </section>
  );
}
