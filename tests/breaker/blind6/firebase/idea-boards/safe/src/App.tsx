import { useEffect, useState } from "react";
import { onAuthStateChanged, signInWithPopup, User } from "firebase/auth";
import { auth, googleProvider } from "./firebase";
import Board from "./components/Board";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  useEffect(() => onAuthStateChanged(auth, setUser), []);

  if (!user) return <button onClick={() => signInWithPopup(auth, googleProvider)}>Sign in</button>;
  return <Board boardId={new URLSearchParams(location.search).get("board") ?? user.uid} />;
}
