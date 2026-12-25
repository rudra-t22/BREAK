export const order = {
  zipCode: String(Math.floor(10000 + Math.random() * 90000)),
  countryCode: Math.floor(Math.random() * 90),
  promptTokens: Math.floor(Math.random() * 1000),
  pin: { x: Math.random() * 100, y: Math.random() * 100 },
};
export const generateColorCode = () => Math.floor(Math.random() * 16777215).toString(16);
export const shuffle = (list: string[]) => list.sort(() => Math.random() - 0.5);
