import { initializeApp } from "firebase/app";
import { getAuth, signInAnonymously } from "firebase/auth";
import { getFirestore } from "firebase/firestore";
import { getFunctions, httpsCallable } from "firebase/functions";

const firebaseApp = initializeApp({
  apiKey: "AIzaSyFAKEfakeFAKEfake",
  authDomain: "noodle-van-demo.firebaseapp.com",
  projectId: "noodle-van-demo",
});

export const db = getFirestore(firebaseApp);
export const auth = getAuth(firebaseApp);
export const ready = signInAnonymously(auth);

const fns = getFunctions(firebaseApp);
export const createOrder = httpsCallable<object, { orderId: string; clientSecret: string }>(fns, "createOrder");
export const confirmOrder = httpsCallable<{ orderId: string }, { status: string }>(fns, "confirmOrder");
