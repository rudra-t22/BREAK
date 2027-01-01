import {
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
} from "https://www.gstatic.com/firebasejs/10.14.0/firebase-auth.js";
import { auth } from "./fb.js";
import { enrolGrower, saveContactCard } from "./growers.js";
import { postSwap, watchSwaps } from "./swaps.js";
import { watchNotices } from "./notices.js";

const byId = (id) => document.getElementById(id);

byId("login-button").addEventListener("click", () => signInWithPopup(auth, new GoogleAuthProvider()));

byId("swap-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await postSwap(byId("swap-offer").value, byId("swap-details").value);
  event.target.reset();
});

byId("contact-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  await saveContactCard(byId("contact-phone").value, byId("contact-hours").value);
});

onAuthStateChanged(auth, (user) => {
  if (user) enrolGrower(user);
});

watchNotices(byId("notices"));
watchSwaps(byId("swaps"));
