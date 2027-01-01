import OpenAI from 'openai';

export const model = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
