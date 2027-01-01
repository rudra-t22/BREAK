import { collection, onSnapshot } from "https://www.gstatic.com/firebasejs/10.14.0/firebase-firestore.js";
import { firestore } from "./fb.js";

export function watchNotices(container) {
  onSnapshot(collection(firestore, "noticeboard"), (snapshot) => {
    container.replaceChildren(
      ...snapshot.docs.map((noticeDoc) => {
        const line = document.createElement("p");
        line.textContent = noticeDoc.data().message;
        return line;
      })
    );
  });
}
