"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

export function OwnerTools({ listingId }: { listingId: string }) {
  const router = useRouter();
  const [note, setNote] = useState("");

  async function remove() {
    const res = await fetch(`/api/listings/${listingId}`, { method: "DELETE" });
    if (res.ok) router.push("/");
    else setNote("Could not remove the listing");
  }

  async function addPhoto(file: File) {
    const body = new FormData();
    body.set("photo", file);
    body.set("listingId", listingId);
    const res = await fetch("/api/photos", { method: "POST", body });
    if (res.ok) router.refresh();
    else setNote("Upload failed");
  }

  return (
    <section>
      <input type="file" accept="image/*" onChange={(e) => e.target.files && addPhoto(e.target.files[0])} />
      <button onClick={remove}>Remove listing</button>
      <p>{note}</p>
    </section>
  );
}
