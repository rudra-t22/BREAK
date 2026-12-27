"use client";

export function UsersTable({ users }: { users: { id: string }[] }) {
  if (!users) return null;
  return <ul>{users.map((user) => <li key={user.id}>{user.id}</li>)}</ul>;
}
