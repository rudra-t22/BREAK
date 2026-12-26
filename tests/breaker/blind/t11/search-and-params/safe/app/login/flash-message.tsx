"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useRef } from "react";

export function FlashMessage() {
  const params = useSearchParams();
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (ref.current) {
      ref.current.textContent = params.get("message");
    }
  }, [params]);

  return <div ref={ref} role="alert" />;
}
