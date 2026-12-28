"use client";

import { useState } from "react";

export default function VoteButton({ id, votes }) {
  const [count, setCount] = useState(votes);

  const vote = async () => {
    const res = await fetch("/api/vote", { method: "POST", body: JSON.stringify({ entryId: id }) });
    if (res.ok) setCount(count + 1);
    else alert((await res.json()).error);
  };

  return <button onClick={vote}>Vote ({count})</button>;
}
