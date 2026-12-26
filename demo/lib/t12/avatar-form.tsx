"use client";

import { useState } from "react";

export function AvatarForm({ api }: { api: string }) {
  const [url, setUrl] = useState("");
  const [message, setMessage] = useState("");

  async function upload(form: FormData) {
    const response = await fetch(api, { method: "POST", body: form });
    const data = await response.json();
    setUrl(data.url ?? "");
    setMessage(data.message ?? "Saved!");
  }

  return (
    <main>
      <h1>Your profile picture</h1>
      <form action={upload}>
        <input type="file" name="avatar" accept="image/png,image/jpeg" />
        <button>Upload</button>
      </form>
      <p>{message}</p>
      {url && <img src={url} alt="Your profile picture" width={128} />}
    </main>
  );
}
