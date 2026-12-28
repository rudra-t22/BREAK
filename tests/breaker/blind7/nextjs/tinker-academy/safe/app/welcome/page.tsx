import Link from "next/link";

export default function WelcomePage() {
  return (
    <main>
      <h1>Thanks for your order!</h1>
      <p>Your course opens as soon as the payment is confirmed, usually within a minute.</p>
      <Link href="/">Back to all courses</Link>
    </main>
  );
}
