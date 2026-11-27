/* Expo config plugin for cashucard-react-native (an Expo app needs a development / EAS build: Expo Go cannot load the
 * NFC module).
 *   iOS:     entitlement com.apple.developer.nfc.readersession.formats = [TAG] (Apple grants it to paid teams only);
 *            Info.plist NFCReaderUsageDescription, and com.apple.developer.nfc.readersession.iso7816.select-identifiers
 *            with the card's AID F043415348554341524401 (card software 3.x) and the 1.x AID F0464F58594341524401 (only so
 *            an older card can be told by its version) added to whatever is there (a Bolt Card / other AIDs are kept).
 *   Android: android.permission.NFC and <uses-feature android:name="android.hardware.nfc" android:required="false"/>.
 * Use it alone, or after react-native-nfc-manager's own plugin (which also adds NDEF to the formats): values are merged. */
const { withEntitlementsPlist, withInfoPlist, withAndroidManifest, AndroidConfig } = require('@expo/config-plugins');

const CARD_AID = 'F043415348554341524401';
const LEGACY_AID = 'F0464F58594341524401';
const merge = (list, add) => Array.from(new Set([...(Array.isArray(list) ? list : []), ...add]));

function withCashuCard(config, props = {}) {
  const usage = props.nfcUsage || 'Reads a card held to the phone, to be paid by it.';
  config = withEntitlementsPlist(config, (c) => {
    c.modResults['com.apple.developer.nfc.readersession.formats'] = merge(c.modResults['com.apple.developer.nfc.readersession.formats'], ['TAG']);
    return c;
  });
  config = withInfoPlist(config, (c) => {
    c.modResults.NFCReaderUsageDescription = c.modResults.NFCReaderUsageDescription || usage;
    c.modResults['com.apple.developer.nfc.readersession.iso7816.select-identifiers'] =
      merge(c.modResults['com.apple.developer.nfc.readersession.iso7816.select-identifiers'], [CARD_AID, LEGACY_AID]);
    return c;
  });
  config = AndroidConfig.Permissions.withPermissions(config, ['android.permission.NFC']);
  config = withAndroidManifest(config, (c) => {
    const m = c.modResults.manifest;
    m['uses-feature'] = m['uses-feature'] || [];
    if (!m['uses-feature'].some((f) => f.$ && f.$['android:name'] === 'android.hardware.nfc')) {
      m['uses-feature'].push({ $: { 'android:name': 'android.hardware.nfc', 'android:required': 'false' } });
    }
    return c;
  });
  return config;
}

module.exports = withCashuCard;
module.exports.CARD_AID = CARD_AID;
module.exports.LEGACY_AID = LEGACY_AID;
