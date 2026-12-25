// 4 digits: a longer PIN changes what users see, so this one gets advice only.
export const generatePin = () => Math.floor(1000 + Math.random() * 9000).toString();
