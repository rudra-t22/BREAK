"use client";

import { formatPrice } from "@acme/utils";

export function Price({ cents }: { cents: number }) {
  return <span>{formatPrice(cents)}</span>;
}
