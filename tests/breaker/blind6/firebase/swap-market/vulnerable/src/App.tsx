import { useEffect, useState } from "react";
import { onAuthStateChanged, signInWithPopup } from "firebase/auth";
import { collection, doc, getDoc, onSnapshot, setDoc } from "firebase/firestore";
import { auth, db, googleProvider } from "./firebase";
import NewListing from "./components/NewListing";
import ListingCard from "./components/ListingCard";

export default function App() {
  const [profile, setProfile] = useState<any>(null);
  const [listings, setListings] = useState<any[]>([]);

  useEffect(
    () =>
      onAuthStateChanged(auth, async (user) => {
        if (!user) return setProfile(null);
        const ref = doc(db, "users", user.uid);
        const snap = await getDoc(ref);
        if (!snap.exists()) {
          await setDoc(ref, { displayName: user.displayName, role: "member" });
        }
        setProfile({ uid: user.uid, ...(await getDoc(ref)).data() });
      }),
    [],
  );

  useEffect(
    () =>
      onSnapshot(collection(db, "listings"), (snap) =>
        setListings(snap.docs.map((d) => ({ id: d.id, ...d.data() }))),
      ),
    [],
  );

  return (
    <main>
      {!profile && <button onClick={() => signInWithPopup(auth, googleProvider)}>Sign in</button>}
      {profile && <NewListing />}
      {listings.map((l) => (
        <ListingCard key={l.id} listing={l} isModerator={profile?.role === "moderator"} />
      ))}
    </main>
  );
}
