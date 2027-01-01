import { useEffect, useState } from "react";
import { db } from "../utils/db.js";

export default function RequestList({ staff }) {
  const [items, setItems] = useState([]);

  const reload = () =>
    db
      .from("repair_requests")
      .select("*")
      .order("opened_at", { ascending: false })
      .then(({ data }) => setItems(data ?? []));

  useEffect(() => {
    reload();
  }, []);

  async function setState(id, state) {
    await db.from("repair_requests").update({ state }).eq("id", id);
    reload();
  }

  return (
    <ul>
      {items.map((item) => (
        <li key={item.id}>
          <b>{item.title}</b> [{item.category}] {item.state}
          {staff && <button onClick={() => setState(item.id, "fixed")}>Mark fixed</button>}
        </li>
      ))}
    </ul>
  );
}
