import { initializeApp } from 'firebase/app';
import { getAuth, signInAnonymously } from 'firebase/auth';
import { getDatabase } from 'firebase/database';
import { getFunctions, httpsCallable } from 'firebase/functions';

const app = initializeApp({
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: 'trivia-tavern-demo.firebaseapp.com',
  databaseURL: 'https://trivia-tavern-demo-default-rtdb.firebaseio.com',
  projectId: 'trivia-tavern-demo',
});

export const database = getDatabase(app);
const functions = getFunctions(app);

export const redeemVoucher = httpsCallable<{ code: string }, { chips: number }>(functions, 'redeemVoucher');
export const writeQuestions = httpsCallable<{ topic: string }, { questions: string[] }>(functions, 'writeQuestions');

export const askBarkeeper = httpsCallable<{ question: string }, { hint: string }>(functions, 'askBarkeeper');

export const ready = signInAnonymously(getAuth(app));
