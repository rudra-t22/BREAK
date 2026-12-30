<script setup>
import { onMounted, ref } from 'vue';
import { useRoute } from 'vue-router';
import { get, push, ref as dbRef, set } from 'firebase/database';
import { httpsCallable } from 'firebase/functions';
import { auth, db, functions } from '../firebase';
import { notifyShop } from '../notify';

const { params } = useRoute();
const radio = ref(null);
const offer = ref(0);
const address = ref('');
const tubeIcon = '<svg viewBox="0 0 10 20"><rect width="10" height="20" rx="5" fill="orange"/></svg>';

onMounted(async () => {
  radio.value = (await get(dbRef(db, `radios/${params.id}`))).val();
});

async function makeOffer() {
  await set(push(dbRef(db, `offers/${params.id}`)), {
    buyerId: auth.currentUser.uid,
    euros: offer.value,
  });
  await notifyShop(`New offer for ${radio.value.model}: ${offer.value} euro`);
}

async function buy() {
  const { data } = await httpsCallable(functions, 'buyRadio')({
    radioId: params.id,
    priceCents: radio.value.priceCents,
    address: address.value,
  });
  sessionStorage.setItem('checkout', data.clientSecret);
  window.location.hash = '#/pay';
}
</script>

<template>
  <article v-if="radio">
    <span v-html="tubeIcon" />
    <h1>{{ radio.model }}</h1>
    <img :src="radio.photoUrl" :alt="radio.model" />
    <p>{{ (radio.priceCents / 100).toFixed(2) }} euro</p>
    <input v-model="address" placeholder="Shipping address" />
    <button @click="buy">Buy it</button>
    <input v-model.number="offer" type="number" min="1" />
    <button @click="makeOffer">Make an offer</button>
  </article>
</template>
