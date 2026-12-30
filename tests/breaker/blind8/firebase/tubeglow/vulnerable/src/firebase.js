import { initializeApp } from 'firebase/app';
import { getAuth } from 'firebase/auth';
import { getDatabase } from 'firebase/database';
import { getFunctions } from 'firebase/functions';
import { getStorage } from 'firebase/storage';

export const app = initializeApp({
  apiKey: 'AIzaSyFAKEfakeFAKEfake',
  authDomain: 'tubeglow-radios.firebaseapp.com',
  databaseURL: 'https://tubeglow-radios-default-rtdb.firebaseio.com',
  projectId: 'tubeglow-radios',
  storageBucket: 'tubeglow-radios.appspot.com',
});

export const auth = getAuth(app);
export const db = getDatabase(app);
export const storage = getStorage(app);
export const functions = getFunctions(app);
