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
      const heading = document.createElement("h3");
      heading.textContent = swap.offer;
      const body = document.createElement("p");
      body.textContent = swap.details;
      card.append(heading, body);
      container.appendChild(card);
    });
  });
}
