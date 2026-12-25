"use client";

type Props = { name: string; query: string };

export function UserSearchResult({ name, query }: Props) {
  const highlighted = name.split(query).join(`<mark>${query}</mark>`);
  return <li dangerouslySetInnerHTML={{ __html: highlighted }} />;
}
