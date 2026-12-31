import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore } from "firebase-admin/firestore";

const app =
  getApps()[0] ??
  initializeApp({
    credential: cert({
      projectId: process.env.FIREBASE_PROJECT_ID ?? "tallyboard-demo",
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL ?? "svc@example.com",
      privateKey: (process.env.FIREBASE_PRIVATE_KEY ?? "FAKE-not-a-key").replace(/\\n/g, "\n"),
    }),
  });

export const adminAuth = getAuth(app);
export const firestore = getFirestore(app);
