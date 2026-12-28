import { getApp, getApps, initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";

// The web config identifies the project, access is decided by firestore.rules
const firebaseConfig = {
  apiKey: "AIzaSyFAKEfakeFAKEfake",
  authDomain: "choir-corner-demo.firebaseapp.com",
  projectId: "choir-corner-demo",
  appId: "1:402918375566:web:5b1f0c9d2e7a4836bd10fa",
};

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const firestore = getFirestore(app);
