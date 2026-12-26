export default function NotesDemo() {
  return (
    <main>
      <h1>Public database (threat 14)</h1>
      <p>
        The notes table in supabase/migrations has no row-level security. Anyone with the public
        key, which every visitor has, can read and change everyone&apos;s notes.
      </p>
      <p>To see the attack on a real local database, run tests/live (see its first lines).</p>
    </main>
  );
}
