"use client";

import { useEffect, useRef } from "react";

type Props = { value: string; onChange: (value: string) => void };

export function Editor({ value, onChange }: Props) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (ref.current && ref.current.innerHTML !== value) {
      ref.current.innerHTML = value;
    }
  }, [value]);

  return (
    <div>
      <button onClick={() => document.execCommand("bold")}>Bold</button>
      <div ref={ref} contentEditable onInput={(e) => onChange(e.currentTarget.innerHTML)} />
    </div>
  );
}
