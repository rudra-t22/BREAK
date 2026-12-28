import type { ReactNode } from "react";

export const metadata = { title: "Plant Swap" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body style={{ maxWidth: 760, margin: "0 auto", fontFamily: "sans-serif" }}>{children}</body>
    </html>
  );
}
