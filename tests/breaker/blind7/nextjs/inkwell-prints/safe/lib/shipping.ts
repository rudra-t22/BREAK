export const SHIPPING = {
  standard: { label: "Standard (3-5 days)", cents: 490 },
  express: { label: "Express (next day)", cents: 1290 },
} as const;

export type ShippingMethod = keyof typeof SHIPPING;
