import Script from "next/script";

export function Identify({ user }: { user: { id: string; name: string } }) {
  return (
    <Script id="identify">
      {`window.analytics.identify("${user.id}", { name: "${user.name}" });`}
    </Script>
  );
}
