/**
 * Drop-in change for cx-store's shieldScan(): add CX Engine as another hash-only reputation source.
 * Only the SHA-256 leaves the phone, same privacy model as the VirusTotal lookup.
 *
 * Also extend your `Reputation["source"]` union in lib/shield/types.ts with "cx-engine".
 */
import { CxEngineClient, toReputation } from "@cx/engine-sdk";

export const cx = new CxEngineClient({
  baseUrl: "https://engine.example.com",
  apiKey: process.env.EXPO_PUBLIC_CX_ENGINE_KEY,
  timeoutMs: 6000,
});

// inside shieldScan(), next to the VirusTotal job:
//
//   jobs.push(
//     cx.lookupHash(sha, opts.signal).then((r) => { reps.push(toReputation(r)); }).catch(() => {}),
//   );
//
// Offline / on-device list: run `cx export --out blocklist.txt` on a schedule and ship the file as
// BUNDLED_BLOCKLIST content or a downloaded feed through setExtraBlocklists().
