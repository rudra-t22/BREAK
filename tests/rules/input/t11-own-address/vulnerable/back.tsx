"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { tidy } from "./address";

export function BackLink() {
  const params = useSearchParams();
  const back = params.get("back") ?? "/";
  return <a href={back}>Back</a>;
}

export function Continue() {
  const next = useSearchParams().get("next");
  const target = tidy(next);
  return <Link href={target}>Continue</Link>;
}
