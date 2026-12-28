import { useEffect, useState } from "react";
import { addDoc, collection, doc, onSnapshot } from "firebase/firestore";
import { auth, db } from "../firebase";

export default function Board({ boardId }: { boardId: string }) {
  const [board, setBoard] = useState<any>(null);
  const [ideas, setIdeas] = useState<string[]>([]);
  const [text, setText] = useState("");
  const [summary, setSummary] = useState("");

  useEffect(() => onSnapshot(doc(db, "boards", boardId), (snap) => setBoard(snap.data())), [boardId]);
  useEffect(
    () =>
      onSnapshot(collection(db, "boards", boardId, "ideas"), (snap) =>
        setIdeas(snap.docs.map((d) => d.data().text)),
      ),
    [boardId],
  );

  async function add() {
    await addDoc(collection(db, "boards", boardId, "ideas"), { text, author: auth.currentUser!.uid });
    setText("");
  }

  async function summarise() {
    const token = await auth.currentUser!.getIdToken();
    const res = await fetch("/api/summarize", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    setSummary((await res.json()).summary);
  }

  return (
    <main>
      <h1>{board?.title}</h1>
      <ul>
        {ideas.map((idea, i) => (
          <li key={i}>{idea}</li>
        ))}
      </ul>
      <input value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={add}>Add idea</button>
      <button onClick={summarise}>
        Summarise
      </button>
      <p>{summary}</p>
    </main>
  );
}
