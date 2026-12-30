import { initializeApp } from 'firebase/app';
import { getAuth } from 'firebase/auth';
import { getFirestore } from 'firebase/firestore';
import { getFunctions, httpsCallable } from 'firebase/functions';

const app = initializeApp({
  apiKey: 'AIzaSyFAKEfakeFAKEfake',
  authDomain: 'ridepool-demo-app.firebaseapp.com',
  projectId: 'ridepool-demo-app',
  appId: '1:100000000001:web:00ab00cd00ef',
});

export const auth = getAuth(app);
export const db = getFirestore(app);
const functions = getFunctions(app);

export const callFunction = async (name, data) => (await httpsCallable(functions, name)(data)).data;
