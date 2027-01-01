import Link from 'next/link';

export default function Landing() {
  return (
    <main>
      <h1>Essaycoach</h1>
      <p>Get feedback on your drafts.</p>
      <Link href="/essays">Start writing</Link>
    </main>
  );
}
