import { doc, getDoc, setDoc } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-firestore.js";
import { auth, firestore } from "./fb.js";

export async function enrolGrower(user) {
  const growerRef = doc(firestore, "growers", user.uid);
  if ((await getDoc(growerRef)).exists()) return;
  await setDoc(growerRef, { displayName: user.displayName, favouriteCrop: "", standing: "grower" });
}

export function saveContactCard(phone, hours) {
  return setDoc(doc(firestore, "contactCards", auth.currentUser.uid), { phone, hours });
}
