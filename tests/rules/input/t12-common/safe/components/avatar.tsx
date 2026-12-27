"use client";
export default function Avatar() {
  async function send(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    await fetch("/api/upload", { method: "POST", body: formData });
  }
  return <form onSubmit={send}><input type="file" name="file" /></form>;
}
