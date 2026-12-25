"use client";

type Props = { name: string; query: string };

export function UserSearchResult({ name, query }: Props) {
  const parts = name.split(query);
  return (
    <li>
      {parts.map((part, i) => (
        <span key={i}>
          {i > 0 && <mark>{query}</mark>}
          {part}
        </span>
      ))}
    </li>
  );
}
