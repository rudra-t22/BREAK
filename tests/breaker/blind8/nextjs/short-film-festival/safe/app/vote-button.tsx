"use client";

import { useState, useTransition } from "react";
import { castVote } from "./vote";

export function VoteButton({ filmId, votes }: { filmId: number; votes: number }) {
  const [note, setNote] = useState("");
  const [busy, start] = useTransition();
  return (
    <button disabled={busy} onClick={() => start(async () => setNote((await castVote(filmId)).message))}>
      {votes} votes {note}
    </button>
  );
}
