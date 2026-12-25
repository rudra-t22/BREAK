import ReactMarkdown from "react-markdown";

type Note = { id: string; markdown: string };

export function NoteBlock({ note }: { note: Note }) {
  return (
    <div id={note.id}>
      <ReactMarkdown>{note.markdown}</ReactMarkdown>
    </div>
  );
}
