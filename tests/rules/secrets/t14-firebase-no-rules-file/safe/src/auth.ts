import { initializeApp } from 'firebase/app';
import { getAuth } from 'firebase/auth';
import type { Timestamp } from 'firebase/firestore';
export const auth = getAuth(initializeApp(config));
