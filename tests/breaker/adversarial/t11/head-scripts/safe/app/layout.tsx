import { themeScript } from "@/lib/theme-script";

const STORAGE_KEY = "theme";

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "Organization",
  name: "Example Shop",
  url: "https://shop.example.com",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
        <script
          dangerouslySetInnerHTML={{
            __html: `(function () {
              var theme = localStorage.getItem("${STORAGE_KEY}") || "light";
              document.documentElement.classList.add(theme === "dark" ? "dark" : "light");
            })();`,
          }}
        />
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
