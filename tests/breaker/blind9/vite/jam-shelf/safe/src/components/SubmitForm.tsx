import { useState } from "react";
import { backend } from "../backend";

const blank = { title: "", pitch: "", description_html: "", play_url: "" };

export function SubmitForm({ onSaved }: { onSaved: () => void }) {
  const [draft, setDraft] = useState(blank);
  const change = (field: keyof typeof blank, value: string) => setDraft({ ...draft, [field]: value });

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const { error } = await backend.from("games").insert(draft);
    if (error) return alert(error.message);
    setDraft(blank);
    onSaved();
  }

  return (
    <form onSubmit={save}>
      <input placeholder="Title" value={draft.title} onChange={(e) => change("title", e.target.value)} />
      <input placeholder="One-line pitch" value={draft.pitch} onChange={(e) => change("pitch", e.target.value)} />
      <textarea
        placeholder="Description (basic HTML allowed)"
        value={draft.description_html}
        onChange={(e) => change("description_html", e.target.value)}
      />
      <input placeholder="https:// link to play" value={draft.play_url} onChange={(e) => change("play_url", e.target.value)} />
      <button>Submit game</button>
    </form>
  );
}
