import { initializeApp } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-auth.js";
import { getFirestore } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-firestore.js";

const firebaseApp = initializeApp({
  apiKey: "AIzaSyFAKEfakeFAKEfake",
  authDomain: "allotment-hub-demo.firebaseapp.com",
  projectId: "allotment-hub-demo",
});

export const auth = getAuth(firebaseApp);
export const firestore = getFirestore(firebaseApp);
