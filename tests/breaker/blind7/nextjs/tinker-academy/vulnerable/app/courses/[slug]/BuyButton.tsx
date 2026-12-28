"use client";

type Props = { courseId: string; title: string; price: number };

export default function BuyButton({ courseId, title, price }: Props) {
  async function buy() {
    const res = await fetch("/api/checkout", {
      method: "POST",
      body: JSON.stringify({ courseId, title, price }),
    });
    const { url } = await res.json();
    window.location.assign(url);
  }

  return <button onClick={buy}>Enroll for ${(price / 100).toFixed(2)}</button>;
}
