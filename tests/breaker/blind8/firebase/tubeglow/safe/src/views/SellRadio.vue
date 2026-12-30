<script setup>
import { ref } from 'vue';
import { push, ref as dbRef, set } from 'firebase/database';
import { getDownloadURL, ref as fileRef, uploadBytes } from 'firebase/storage';
import { auth, db, storage } from '../firebase';

const model = ref('');
const price = ref(80);
const photo = ref(null);
const done = ref(false);
const problem = ref('');
const allowed = ['image/jpeg', 'image/png', 'image/webp'];

async function publish() {
  if (!allowed.includes(photo.value.type) || photo.value.size >= 5 * 1024 * 1024) {
    problem.value = 'Use a JPG, PNG or WebP photo below 5 MB';
    return;
  }
  const uid = auth.currentUser.uid;
  const target = fileRef(storage, `radios/${uid}/${Date.now()}-${photo.value.name}`);
  await uploadBytes(target, photo.value, { contentType: photo.value.type });

  await set(push(dbRef(db, 'radios')), {
    sellerId: uid,
    model: model.value,
    priceCents: Math.round(price.value * 100),
    photoUrl: await getDownloadURL(target),
  });
  done.value = true;
}
</script>

<template>
  <form @submit.prevent="publish">
    <input v-model="model" placeholder="Brand and model" required />
    <input v-model.number="price" type="number" min="1" />
    <input type="file" required @change="photo = $event.target.files[0]" />
    <button>Put it in the window</button>
    <p v-if="problem">{{ problem }}</p>
    <p v-if="done">Your radio is for sale.</p>
  </form>
</template>
