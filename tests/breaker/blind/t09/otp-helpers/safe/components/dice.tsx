"use client";

import { useState } from "react";
import { randomBetween } from "@/lib/random";

export function Dice() {
  const [face, setFace] = useState(1);
  return <button onClick={() => setFace(randomBetween(1, 6))}>Rolled {face}</button>;
}
