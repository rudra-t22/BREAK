import { deleteDoc, doc } from "firebase/firestore";
import { db } from "../firebase";

export default function ListingCard({ listing, isModerator }: { listing: any; isModerator: boolean }) {
  return (
    <article>
      <img src={listing.photoUrl} alt="" />
      <h2>{listing.title}</h2>
      <p>{listing.description}</p>
      {isModerator && <button onClick={() => deleteDoc(doc(db, "listings", listing.id))}>Remove</button>}
    </article>
  );
}
