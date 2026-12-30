import { useEffect, useState } from "react";
import { createFileRoute, useRouter } from "@tanstack/react-router";
import { z } from "zod";
import { confirmPayment, getStay, saveGuestNames, startPayment } from "@/lib/stays.functions";

export const Route = createFileRoute("/stays/$stayId")({
  ssr: false,
  validateSearch: z.object({ paid: z.coerce.number().optional() }),
  loader: ({ params }) => getStay({ data: { stayId: params.stayId } }),
  component: StayPage,
});

function StayPage() {
  const stay = Route.useLoaderData();
  const { paid } = Route.useSearch();
  const router = useRouter();
  const [names, setNames] = useState(stay?.guest_names ?? "");

  useEffect(() => {
    if (paid && stay && stay.status !== "paid") {
      confirmPayment({ data: { stayId: stay.id } }).then(() => router.invalidate());
    }
  }, [paid, stay, router]);

  if (!stay) return <p>We could not find this stay.</p>;

  const pay = async () => {
    const { url } = await startPayment({ data: { stayId: stay.id } });
    if (url) window.location.assign(url);
  };

  return (
    <main className="mx-auto max-w-xl space-y-4 p-6">
      <h1 className="text-2xl font-semibold">{stay.chalets?.name}</h1>
      <p>{stay.arrival} to {stay.departure}</p>
      <textarea value={names} onChange={(e) => setNames(e.target.value)} />
      <button onClick={() => saveGuestNames({ data: { stayId: stay.id, guestNames: names } })}>Save names</button>
      {stay.status === "paid" ? <p>Door code: {stay.door_code}</p> : <button onClick={pay}>Pay now</button>}
    </main>
  );
}
