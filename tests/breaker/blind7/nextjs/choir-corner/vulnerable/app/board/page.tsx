"use client";

import { addDoc, collection, onSnapshot, orderBy, query, serverTimestamp } from "firebase/firestore";
import { useEffect, useState } from "react";
import { auth, firestore } from "@/lib/firebase";

type Post = { id: string; text: string };

export default function Board() {
  const [posts, setPosts] = useState<Post[]>([]);
  const [text, setText] = useState("");

  useEffect(() => {
    const newest = query(collection(firestore, "posts"), orderBy("at", "desc"));
    return onSnapshot(newest, (snap) => setPosts(snap.docs.map((d) => ({ id: d.id, text: d.data().text }))));
  }, []);

  async function send() {
    await addDoc(collection(firestore, "posts"), { text, authorId: auth.currentUser?.uid, at: serverTimestamp() });
    setText("");
  }

  return (
    <main>
      <h1>Message board</h1>
      <input value={text} onChange={(e) => setText(e.target.value)} />
      <button onClick={send}>Post</button>
      {posts.map((p) => (
        <p key={p.id}>{p.text}</p>
      ))}
    </main>
  );
}
