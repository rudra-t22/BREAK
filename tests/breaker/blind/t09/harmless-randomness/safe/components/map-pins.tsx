"use client";

import { useState } from "react";

export function DemoMap() {
  const [pins] = useState(() =>
    Array.from({ length: 5 }, () => ({ top: Math.random() * 100, left: Math.random() * 100 })),
  );

  return (
    <div className="relative h-64">
      {pins.map((pin, i) => (
        <span key={i} className="absolute" style={{ top: `${pin.top}%`, left: `${pin.left}%` }} />
      ))}
    </div>
  );
}
