import { doc, getDoc, setDoc, updateDoc } from "firebase/firestore";
import { db } from "./firebase.js";

export async function ensureProfile(user) {
  const ref = doc(db, "users", user.uid);
  const snapshot = await getDoc(ref);
  if (!snapshot.exists()) {
    await setDoc(ref, { nickname: user.displayName ?? "New learner", about: "", role: "learner" });
  }
}

export function saveProfile(uid, nickname, about) {
  return updateDoc(doc(db, "users", uid), { nickname, about });
}
