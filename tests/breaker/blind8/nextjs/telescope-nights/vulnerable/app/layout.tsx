import type { ReactNode } from "react";

const nightMode = `try{if(localStorage.getItem("red-light")==="1")document.documentElement.classList.add("red")}catch(e){}`;

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: nightMode }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
