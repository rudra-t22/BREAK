import { addDoc, collection, deleteDoc, doc, getDocs, query, serverTimestamp, updateDoc, where } from "firebase/firestore";
import { auth, db } from "./firebase.js";

export async function publicDecks() {
  const snap = await getDocs(query(collection(db, "decks"), where("isPublic", "==", true)));
  return snap.docs.map((d) => ({ id: d.id, ...d.data() }));
}

export function createDeck(title, subject) {
  return addDoc(collection(db, "decks"), {
    ownerId: auth.currentUser.uid,
    title,
    subject,
    isPublic: false,
    votes: 0,
    createdAt: serverTimestamp(),
  });
}

export const renameDeck = (deckId, title) => updateDoc(doc(db, "decks", deckId), { title });
export const removeDeck = (deckId) => deleteDoc(doc(db, "decks", deckId));

export function addCard(deckId, front, back) {
  return addDoc(collection(db, "decks", deckId, "cards"), { front, back });
}
