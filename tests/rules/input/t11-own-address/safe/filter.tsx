"use client";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { makeAddress } from "./address";

export function SortLink({ sort }: { sort: string }) {
  const path = usePathname();
  const params = useSearchParams();
  const next = new URLSearchParams(params.toString());
  next.set("sort", sort);
  return <Link href={makeAddress(path, next)}>{sort}</Link>;
}

export function SearchBox() {
  const router = useRouter();
  const params = useSearchParams();
  const words = params.get("words") ?? "";
  return <button onClick={() => router.push(makeAddress("/search", { words }))}>Search</button>;
}
