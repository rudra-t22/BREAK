import { getApps, initializeApp } from "firebase/app";
import { getMessaging } from "firebase/messaging";

const firebaseConfig = {
  apiKey: "AIzaSyFAKEfake0123456789",
  authDomain: "acme-fake.firebaseapp.com",
  projectId: "acme-fake",
  messagingSenderId: "123456789012",
  appId: "1:123456789012:web:fa4efa4efa4efa4e",
};

export const app = getApps()[0] ?? initializeApp(firebaseConfig);
export const messaging = () => getMessaging(app);
