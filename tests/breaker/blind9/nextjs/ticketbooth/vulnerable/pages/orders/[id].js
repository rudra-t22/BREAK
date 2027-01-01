import { useEffect, useState } from 'react';
import { useRouter } from 'next/router';

export default function OrderPage() {
  const { query, isReady } = useRouter();
  const [order, setOrder] = useState(null);

  useEffect(() => {
    if (!isReady) return;
    fetch(`/api/orders/${query.id}`)
      .then((r) => (r.ok ? r.json() : null))
      .then(setOrder);
  }, [isReady, query.id]);

  if (!order) return <p>Loading</p>;
  return (
    <main>
      <h1>{order.show.title}</h1>
      <p>
        {order.seats} seats, {order.status}
      </p>
    </main>
  );
}
