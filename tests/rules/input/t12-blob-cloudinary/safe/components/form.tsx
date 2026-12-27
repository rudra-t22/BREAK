"use client";
import { upload } from "@vercel/blob/client";

export function Form() {
  async function send(file: File) {
    const body = new FormData();
    body.append("file", file);
    await axios.put("/api/x", body);
    await upload(file.name, file, { access: "public", handleUploadUrl: "/api/token" });
  }
  return <input type="file" onChange={(e) => send(e.target.files![0])} />;
}
