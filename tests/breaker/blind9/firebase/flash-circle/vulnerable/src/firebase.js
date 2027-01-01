import { initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";
import { getFunctions, httpsCallable } from "firebase/functions";

const app = initializeApp({
  apiKey: "AIzaSyFAKEfakeFAKEfake",
  authDomain: "flash-circle-demo.firebaseapp.com",
  projectId: "flash-circle-demo",
});

export const auth = getAuth(app);
export const db = getFirestore(app);
const functions = getFunctions(app);

export const callGenerateCards = httpsCallable(functions, "generateCards");
export const callUpvote = httpsCallable(functions, "upvoteDeck");
export const callTakeDown = httpsCallable(functions, "takeDownDeck");
