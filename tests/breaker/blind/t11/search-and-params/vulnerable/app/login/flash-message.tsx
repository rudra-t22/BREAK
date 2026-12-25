"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useRef } from "react";

export function FlashMessage() {
  const params = useSearchParams();
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const message = params.get("message");
    if (ref.current && message) {
      ref.current.innerHTML = message;
    }
  }, [params]);

  return <div ref={ref} role="alert" />;
}
