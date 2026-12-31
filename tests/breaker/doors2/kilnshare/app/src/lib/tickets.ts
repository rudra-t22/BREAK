import { createHash, randomBytes } from "node:crypto";

const LIFETIME_MS = 12 * 60 * 60 * 1000;

interface Ticket {
  memberId: number;
  expires: number;
}

const digest = (raw: string) => createHash("sha256").update(raw).digest("hex");

export class TicketDrawer {
  private tickets = new Map<string, Ticket>();

  issue(memberId: number): string {
    const raw = randomBytes(32).toString("base64url");
    this.tickets.set(digest(raw), { memberId, expires: Date.now() + LIFETIME_MS });
    return raw;
  }

  redeem(raw: string): number | null {
    const ticket = this.tickets.get(digest(raw));
    if (!ticket) return null;
    if (ticket.expires < Date.now()) {
      this.tickets.delete(digest(raw));
      return null;
    }
    return ticket.memberId;
  }
}

export const drawer = new TicketDrawer();
