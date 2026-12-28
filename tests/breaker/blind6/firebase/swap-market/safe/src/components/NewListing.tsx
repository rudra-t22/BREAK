import { useState } from "react";
import { addDoc, collection } from "firebase/firestore";
import { getDownloadURL, getStorage, ref, uploadBytes } from "firebase/storage";
import { app, auth, db } from "../firebase";

export default function NewListing() {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [photo, setPhoto] = useState<File | null>(null);

  async function publish() {
    if (!photo) return;
    const uid = auth.currentUser!.uid;
    const target = ref(getStorage(app), `listings/${uid}/${crypto.randomUUID()}`);
    await uploadBytes(target, photo);
    await addDoc(collection(db, "listings"), {
      ownerId: uid,
      title,
      description,
      photoUrl: await getDownloadURL(target),
    });
  }

  return (
    <form onSubmit={(e) => { e.preventDefault(); publish(); }}>
      <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Title" />
      <textarea value={description} onChange={(e) => setDescription(e.target.value)} />
      <input type="file" accept="image/*" onChange={(e) => setPhoto(e.target.files?.[0] ?? null)} />
      <button>Publish</button>
    </form>
  );
}
