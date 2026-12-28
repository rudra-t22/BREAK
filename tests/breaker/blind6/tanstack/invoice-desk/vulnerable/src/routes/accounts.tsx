import { createFileRoute } from "@tanstack/react-router";
import { listAllAccounts } from "@/lib/admin.functions";

export const Route = createFileRoute("/accounts")({
  loader: () => listAllAccounts(),
  component: AccountsPage,
});

function AccountsPage() {
  const accounts = Route.useLoaderData();
  return (
    <ul>
      {accounts.map((a) => (
        <li key={a.id}>
          {a.company} ({a.email}) on {a.plan}
        </li>
      ))}
    </ul>
  );
}
