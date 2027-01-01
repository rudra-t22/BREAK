import {
  addDoc,
  collection,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
} from "https://www.gstatic.com/firebasejs/10.14.0/firebase-firestore.js";
import { auth, firestore } from "./fb.js";

export function postSwap(offer, details) {
  return addDoc(collection(firestore, "swaps"), {
    growerUid: auth.currentUser.uid,
    offer,
    details,
    postedAt: serverTimestamp(),
  });
}

export function watchSwaps(container) {
  const newest = query(collection(firestore, "swaps"), orderBy("postedAt", "desc"));
  onSnapshot(newest, (snapshot) => {
    container.innerHTML = "";
    snapshot.forEach((swapDoc) => {
      const swap = swapDoc.data();
      const card = document.createElement("article");
      card.className = "card";
      card.innerHTML = `<h3>${swap.offer}</h3><p>${swap.details}</p>`;
      container.appendChild(card);
    });
  });
}
