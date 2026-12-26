export type Account = { id: number; name: string; email: string; role: string };
type NewAccount = { name: string; email: string; role?: string };

const accounts: Account[] = [];

// Works like the Prisma database client, but keeps the accounts in memory.
export const db = {
  user: {
    async create({ data }: { data: NewAccount }): Promise<Account> {
      const account = { id: accounts.length + 1, role: "user", ...data };
      accounts.push(account);
      return account;
    },
  },
};
