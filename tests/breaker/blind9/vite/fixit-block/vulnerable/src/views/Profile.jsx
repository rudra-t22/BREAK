import { useState } from "react";
import { db } from "../utils/db.js";

export default function Profile({ me }) {
  const [fullName, setFullName] = useState(me.full_name ?? "");
  const [flat, setFlat] = useState(me.flat_number ?? "");

  async function save() {
    await db.from("residents").update({ full_name: fullName, flat_number: flat }).eq("id", me.id);
  }

  async function exportDirectory() {
    const { data } = await db.functions.invoke("resident-directory");
    console.table(data?.residents);
  }

  return (
    <aside>
      <input value={fullName} onChange={(e) => setFullName(e.target.value)} />
      <input value={flat} onChange={(e) => setFlat(e.target.value)} />
      <button onClick={save}>Save profile</button>
      {me.role === "manager" && <button onClick={exportDirectory}>Resident directory</button>}
    </aside>
  );
}
