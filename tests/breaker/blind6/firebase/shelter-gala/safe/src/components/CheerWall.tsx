import { useEffect, useState } from "react";
import { getDatabase, limitToLast, onValue, push, query, ref } from "firebase/database";
import { signInAnonymously } from "firebase/auth";
import { app, auth } from "../firebase";

const rtdb = getDatabase(app);

export default function CheerWall() {
  const [cheers, setCheers] = useState<string[]>([]);
  const [text, setText] = useState("");

  useEffect(
    () =>
      onValue(query(ref(rtdb, "cheers"), limitToLast(50)), (snap) =>
        setCheers(Object.values(snap.val() ?? {}).map((c: any) => c.text)),
      ),
    [],
  );

  return (
    <section>
      {cheers.map((c, i) => (
        <p key={i}>{c}</p>
      ))}
      <input value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={() => signInAnonymously(auth).then(() => push(ref(rtdb, "cheers"), { text }))}>Cheer</button>
    </section>
  );
}
