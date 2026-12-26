"use client";

import { useState } from "react";

export function GuessGame() {
  const [secretNumber, setSecretNumber] = useState(() => Math.floor(Math.random() * 100) + 1);
  const [message, setMessage] = useState("Guess a number from 1 to 100");

  function guess(value: number) {
    if (value === secretNumber) {
      setMessage("Correct! New round.");
      setSecretNumber(Math.floor(Math.random() * 100) + 1);
    } else {
      setMessage(value < secretNumber ? "Higher" : "Lower");
    }
  }

  return <input type="number" aria-label={message} onChange={(e) => guess(+e.target.value)} />;
}
