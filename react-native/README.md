# cashucard-react-native

The NFC transport for `cashucard` on React Native, over `react-native-nfc-manager` **3.17.5** (compiled against that
version's published `index.d.ts`). A 4.x line of `react-native-nfc-manager` exists; this package is not built or tested
against it.

```ts
import { Platform } from 'react-native';
import { nfcTransport, cardReaderAvailable } from 'cashucard-react-native';

if (!(await cardReaderAvailable())) showNoCardReader();      // NO CARD READER, and hide CARD
const transport = nfcTransport({ platform: Platform.OS as 'ios' | 'android' });
// await sale.card(transport, { confirm, onStage, askPin })
```

One `begin` .. `end` is one NFC session, one tap. `begin` opens the session before the payer is told to tap (or iOS may
read the card's NFC tag and show its web address in a banner instead) and retries while iOS is still closing the last
session. The session is an ISO 7816 tag session, never an NDEF one: the OS selecting the card's tag in the middle of a payment
drops the payment (nothing is spent, but the tap is lost). Every command goes through `cashucard`'s gate: SELECT of the
card's AID, then only the receiver's class-B0 instructions. Keep this card path apart from any Bolt Card (LNURL-withdraw)
path: a card that answers the card's AID is never read for NDEF, and a Bolt Card never answers it.

## iOS

The NFC Tag Reading capability is granted by Apple to **paid developer teams only**.

Entitlements (`*.entitlements`):

```xml
<key>com.apple.developer.nfc.readersession.formats</key>
<array>
  <string>TAG</string>
</array>
```

`Info.plist` (add the card's AIDs to any list you already have):

```xml
<key>NFCReaderUsageDescription</key>
<string>Reads a card held to the phone, to be paid by it.</string>
<key>com.apple.developer.nfc.readersession.iso7816.select-identifiers</key>
<array>
  <string>F043415348554341524401</string>
  <string>F0464F58594341524401</string>
</array>
```

The first is the card's applet (card software 3.x). The second is the applet of card software 1.x: listed only so that such
a card is refused by name with its version (`OlderCardError`); without it iOS does not hand the session such a card at all,
and the reader can only say "not a card". iOS hands a session only cards that answer an AID in that list. A session lasts
about 60 s at most.

## Android

`AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.NFC" />
<uses-feature android:name="android.hardware.nfc" android:required="false" />
```

The transport uses reader mode (`NfcAdapter.FLAG_READER_NFC_A | FLAG_READER_SKIP_NDEF_CHECK`), so the card's NFC tag opens no
browser and is not read in the middle of a payment, and sets the IsoDep timeout to 5 s (one card signature takes about 0.5 to
0.7 s; a card over its per-tap limit answers each SIGN "not yet" after a signature of its own work, for as long as it sets). Reader mode needs no tech list. If your
app also dispatches by intent filter, the tech list is:

`res/xml/cashucard_nfc_tech.xml`

```xml
<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2">
  <tech-list>
    <tech>android.nfc.tech.IsoDep</tech>
  </tech-list>
</resources>
```

```xml
<intent-filter>
  <action android:name="android.nfc.action.TECH_DISCOVERED" />
</intent-filter>
<meta-data android:name="android.nfc.action.TECH_DISCOVERED" android:resource="@xml/cashucard_nfc_tech" />
```

## Expo

`app.plugin.cjs` writes all of the above (merging with what is there, so it can follow react-native-nfc-manager's own
plugin):

```json
{ "expo": { "plugins": [["cashucard-react-native/app.plugin.cjs", { "nfcUsage": "Reads a Cashu Card held to the phone, to be paid by it." }]] } }
```

An Expo app then needs a development or EAS build; Expo Go cannot load the NFC module.

Use the matching 0.4.0 reader and the release installation commands. [Install and build](https://github.com/cashucard/cashu-card-typescript#install)
