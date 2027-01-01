import Link from 'next/link';

export default function Welcome() {
  return (
    <main>
      <h1>Pawsit</h1>
      <p>Drop-in visits for cats and dogs, $18 each.</p>
      <Link href="/join">Create an account</Link>
      <Link href="/book">Book a visit</Link>
    </main>
  );
}
