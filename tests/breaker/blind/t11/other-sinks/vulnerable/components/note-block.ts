import { createElement } from "react";

type Note = { id: string; html: string };

export function NoteBlock({ note }: { note: Note }) {
  return createElement("div", { id: note.id, dangerouslySetInnerHTML: { __html: note.html } });
}
