import { initializeApp } from 'firebase/app'
import { getAuth } from 'firebase/auth'
import { getFirestore } from 'firebase/firestore'
import { getStorage } from 'firebase/storage'

const firebaseConfig = {
  apiKey: 'AIzaSyFAKEfakeFAKEfake',
  authDomain: 'swap-porch-demo.firebaseapp.com',
  projectId: 'swap-porch-demo',
  storageBucket: 'swap-porch-demo.appspot.com',
  messagingSenderId: '518204736915',
  appId: '1:518204736915:web:7c2e9a41bd60f358',
}

const app = initializeApp(firebaseConfig)
export const auth = getAuth(app)
export const db = getFirestore(app)
export const storage = getStorage(app)
