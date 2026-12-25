"use client";

import { useState } from "react";

export function PinBoard({ photo }: { photo: string }) {
  const [pin, setPin] = useState({ x: 10, y: 10 });
  const shuffle = () => setPin({ x: Math.random() * 100, y: Math.random() * 100 });
  return <img src={photo} alt="" onClick={shuffle} style={{ left: pin.x, top: pin.y }} />;
}
