import { createPrivateKey } from 'node:crypto';

const pem = `-----BEGIN PRIVATE KEY-----
${process.env.SIGNING_KEY_BASE64}
-----END PRIVATE KEY-----`;

export const key = createPrivateKey(pem);
