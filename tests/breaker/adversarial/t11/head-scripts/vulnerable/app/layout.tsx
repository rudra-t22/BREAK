import { cookies } from "next/headers";

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const theme = (await cookies()).get("theme")?.value;
  return (
    <html lang="en">
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `document.documentElement.className = "${theme}";`,
          }}
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
