import { CustomersTable } from "../../../lib/t01/customers-table";
import { listCustomers } from "../../../lib/t01/session";

export const dynamic = "force-dynamic";

// The bug: the shop only shows the link to admins, but anyone can type /admin.
export default async function AdminPage() {
  const customers = await listCustomers();
  return <CustomersTable customers={customers} />;
}
