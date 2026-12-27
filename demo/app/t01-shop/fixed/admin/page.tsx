import { notFound } from "next/navigation";
import { CustomersTable } from "../../../../lib/t01/customers-table";
import { getSignedInUser, listCustomers } from "../../../../lib/t01/session";

// Fixed by hand: the server checks the role before it loads anything.
export default async function FixedAdminPage() {
  const user = await getSignedInUser();
  if (user?.role !== "admin") notFound();
  const customers = await listCustomers();
  return <CustomersTable customers={customers} />;
}
