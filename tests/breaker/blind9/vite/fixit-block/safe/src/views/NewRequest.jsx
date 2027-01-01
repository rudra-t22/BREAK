import { useState } from "react";
import { db } from "../utils/db.js";
import { suggestCategory } from "../utils/suggestCategory.js";

export default function NewRequest() {
  const [title, setTitle] = useState("");
  const [details, setDetails] = useState("");
  const [photo, setPhoto] = useState(null);

  async function submit(e) {
    e.preventDefault();
    const category = await suggestCategory(details);
    const { data, error } = await db.from("repair_requests").insert({ title, details, category }).select().single();
    if (error) return alert(error.message);
    if (photo) {
      const body = new FormData();
      body.append("requestId", data.id);
      body.append("photo", photo);
      await db.functions.invoke("upload-photo", { body });
    }
    setTitle("");
    setDetails("");
  }

  return (
    <form onSubmit={submit}>
      <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What is broken?" />
      <textarea value={details} onChange={(e) => setDetails(e.target.value)} />
      <input type="file" accept="image/*" onChange={(e) => setPhoto(e.target.files[0])} />
      <button>Report</button>
    </form>
  );
}
