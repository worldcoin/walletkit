import { expect, test } from "@playwright/test";
import type { WalletKit } from "../dist/index.js";
import fixture from "./fixture/embedding-similarity.json" with { type: "json" };

// Synthetic Orb credential and signed metadata from walletkit-core's
// embedding_similarity_runs_the_attested_trusted_release and engine::tests::provider.
test("the WASM worker prepares the native Orb match and rejects tampering", async ({
  page,
}) => {
  await page.route("https://**", (route) => {
    if (new URL(route.request().url()).pathname.endsWith("/packed-account")) {
      return route.fulfill({
        json: { packed_account_data: "0x2a" },
        headers: { "access-control-allow-origin": "*" },
      });
    }
    return route.abort();
  });
  await page.goto("/");
  await page.waitForFunction(() => "initializeWalletKit" in window);
  const bytesFromHex = (hex: string) =>
    Uint8Array.from(Buffer.from(hex, "hex"));
  const result = await page.evaluate(
    async ({ request, credential, metadata, releaseHash }) => {
      const wallet: WalletKit = await (window as any).initializeWalletKit();
      try {
        const now = 1700000000n;
        const encode = (s: string) => new TextEncoder().encode(s);
        const proof = await wallet.ProofRequest.fromJson(
          JSON.stringify(request),
        );
        const params = await proof.embeddingSimilarity();
        const keys = await wallet.StorageKeys.fromBytes(
          new Uint8Array(32).fill(4),
        );
        const paths = await wallet.StoragePaths.fromRoot(
          "/walletkit/embedding",
        );
        const store = await wallet.CredentialStore.new(paths, keys);
        const auth = await wallet.Authenticator.initWithDefaults(
          new Uint8Array(32).fill(19),
          undefined,
          "staging",
          "us",
          await wallet.EmbeddedZkArtifacts.new(),
          store,
        );
        await auth.initStorage(now);
        await store.storeCredential(
          await wallet.Credential.fromBytes(encode(JSON.stringify(credential))),
          await wallet.FieldElement.fromU64(1n),
          BigInt(credential.expires_at),
          undefined,
          now,
        );
        const schema = await auth.embeddingSimilarityCredential(proof, now);
        const billing = await wallet.FieldElement.fromU64(11n);
        const challenge = encode("challenge image");
        const wrong = encode("wrong image");
        const build = (image: Uint8Array, hash = releaseHash) =>
          auth.buildEmbeddingSimilarityRequest(
            proof,
            {
              credentialImage: encode("credential image"),
              binding: {
                kind: "orb",
                hashesJson: encode('{"thumbnail.png":"00"}'),
              },
              liveCapture: {
                label: "live_frame",
                data: encode("live_frame image"),
              },
              evidence: [],
              challenge: image,
            },
            {
              iss: "https://engines.example.com",
              metadataJson: encode(JSON.stringify(metadata)),
              releaseHash: hash,
            },
            billing,
            now,
          );
        const attempt = await build(challenge);
        const expiry = await attempt.expiresAt();
        attempt.free();
        const errorCode = (error: { code: string }) => error.code;
        return {
          schema,
          expiry,
          challengeHash: params?.challengeHash,
          matches: await proof.matchesChallenge(challenge),
          mismatch: await proof.matchesChallenge(wrong),
          wrongChallenge: await build(wrong).catch(errorCode),
          wrongRelease: await build(challenge, new Uint8Array(32)).catch(
            errorCode,
          ),
        };
      } finally {
        await wallet.close();
      }
    },
    {
      ...fixture,
      releaseHash: bytesFromHex(fixture.releaseHash),
    },
  );
  expect(result).toEqual({
    schema: 1n,
    expiry: 1700000300n,
    challengeHash: bytesFromHex(fixture.request.challenge_hash.slice(2)),
    matches: true,
    mismatch: false,
    wrongChallenge: "Flamingo",
    wrongRelease: "Flamingo",
  });
});
