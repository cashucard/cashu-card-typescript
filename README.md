# Cashu Card TypeScript SDK

The `cashucard` reader works with Cashu Card firmware 3.0 and 3.1. A merchant app can read a balance, load eCash, accept an online card payment, record an offline payment for settlement, and return change to its original card. The companion `cashucard-react-native` package connects the reader to Core NFC on iOS and IsoDep on Android. Both packages contain the same runtime code used by Cashu Card POS 1.2.0 build 14.

## Install

Install the reader, its matching NFC adapter, and the supported native transport dependency in your React Native application. A reader that provides its own transport only needs `cashucard`.

```sh
npm install --save-exact cashucard@0.4.0 cashucard-react-native@0.4.0 react-native-nfc-manager@3.17.5
```

The [reader on npm](https://www.npmjs.com/package/cashucard) and the [NFC adapter on npm](https://www.npmjs.com/package/cashucard-react-native) have the same package bytes as the archives in the [GitHub release](https://github.com/cashucard/cashu-card-typescript/releases/tag/v0.4.0).

Keep the app lockfile. POS resolves `@noble/curves`, `@noble/hashes`, `@scure/base` and `@scure/bip32` at 2.4.0. In a React Native app, load secure randomness, text encoding and URL support before importing the reader. The [POS entry point](https://github.com/cashucard/cashu-card-pos/blob/main/index.js) shows the complete order. [NFC phone setup](./react-native/README.md)

## Read a balance

Connect the NFC tap to an explicit action in the app. The reader opens and closes the session and reads the amounts listed on the card. A sale separately settles the payment with its mint.

```ts
import { Platform } from 'react-native';
import { readCardBalance } from 'cashucard';
import { cardReaderAvailable, nfcTransport } from 'cashucard-react-native';

export async function checkBalance() {
  if (Platform.OS !== 'ios' && Platform.OS !== 'android') {
    throw new Error('Use an iPhone or Android phone for NFC.');
  }
  if (!(await cardReaderAvailable())) throw new Error('NFC is unavailable.');
  return readCardBalance(nfcTransport({ platform: Platform.OS }));
}
```

## Integrate a checkout

Use a single live reader instance per journal. Open a sale with a stable ID, show the holder its amount and change terms, and commit settlement and merchant deliveries idempotently. Store the merchant journal durably and keep its generation counter separately. Keep the journal of an offline sale until the mint confirms settlement. [Payment and recovery walkthrough](https://github.com/cashucard/cashu-card-pos/blob/main/docs/developer-guide.md)

## Build and test

Use Node.js 22.13 or later. Build the reader before the NFC transport, which consumes its declarations.

```sh
npm ci
npm run build
(cd react-native && npm ci && npm run build)
npm run typecheck
npm test
```

MIT-licensed. Developed by getfoxy and Cashu Card contributors, with the POS reader extensions from Island Bitcoin. [License](./LICENSE)
