import type { User } from "./session";

export function CustomersTable({ customers }: { customers: User[] }) {
  return (
    <main>
      <h1>Admin: customers</h1>
      <ul>
        {customers.map((customer) => (
          <li key={customer.id}>
            {customer.name}: {customer.email}
          </li>
        ))}
      </ul>
    </main>
  );
}
