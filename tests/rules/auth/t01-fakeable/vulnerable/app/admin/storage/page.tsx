"use client";

export default function Page() {
  const role = localStorage.getItem("role");
  if (role !== "admin") return <p>No access</p>;
  return <h1>Admin</h1>;
}
