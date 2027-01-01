import { GoogleAuthProvider, onAuthStateChanged, signInWithPopup } from "firebase/auth";
import { auth, callUpvote } from "./firebase.js";
import { createDeck, publicDecks } from "./decks.js";
import { ensureProfile } from "./profile.js";

const list = document.querySelector("#decks");

async function render() {
  const decks = await publicDecks();
  list.replaceChildren(
    ...decks.map((deck) => {
      const item = document.createElement("li");
      item.textContent = `${deck.title} (${deck.subject}) ${deck.votes} votes `;
      const vote = document.createElement("button");
      vote.textContent = "Upvote";
      vote.onclick = async () => {
        await callUpvote({ deckId: deck.id });
        render();
      };
      item.append(vote);
      return item;
    })
  );
}

document.querySelector("#signin").onclick = () => signInWithPopup(auth, new GoogleAuthProvider());

document.querySelector("#new-deck").onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  await createDeck(form.get("title"), form.get("subject"));
  event.target.reset();
};

onAuthStateChanged(auth, async (user) => {
  if (user) await ensureProfile(user);
  render();
});
