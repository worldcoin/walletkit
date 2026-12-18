// Compile-only check of the published typings, as a consumer sees them. The page API
// is derived from the generated declarations, so this guards the derivation: class
// statics, instance methods, records and free functions must keep their types, and
// worker internals must stay out of reach.
import type {
  Authenticator,
  CredentialRecord,
  CredentialImageBinding,
  EmbeddingSimilarityInputs,
  EmbeddingSimilarityRequest,
  FaceAmpcShare,
  FlamingoAttempt,
  FlamingoRelease,
  LabeledInput,
  SelfieCheckEnrollment,
  GatewayRequestStatus,
  RegistrationStatus,
  FaceEmbedding,
  SelfieEmbeddingResult,
  PoseGuardCapture,
  PoseGuardImages,
  PoseGuardOptions,
  PoseGuardPrompt,
  PoseGuardTarget,
  SelfieCaptureFailure,
  SelfieChallengeFailure,
  SelfieEnrollmentBundle,
  SelfieEnrollmentField,
  SelfieEnrollmentResult,
  SelfieFailure,
  WalletKit,
} from "../../dist/index.js";

declare const walletkit: WalletKit;

export async function consumer() {
  const enrollment: SelfieEmbeddingResult =
    await walletkit.extractSelfieEmbedding("{}", new Uint8Array());
  if (enrollment.status === "success") {
    const embedding: FaceEmbedding = enrollment.embedding;
    const vector: string = embedding.embedding;
    const version: string = embedding.embeddingVersion;
    const backend: string = embedding.embeddingInferenceBackend;
    void [vector, version, backend];
  }
  // @ts-expect-error image bytes must be a Uint8Array
  await walletkit.extractSelfieEmbedding("{}", "image");
  // @ts-expect-error enrollment takes only a policy and image
  await walletkit.extractSelfieEmbedding("{}", new Uint8Array(), () => ({}));
  // @ts-expect-error the standalone client export must not leak into this facade
  void walletkit.extractEmbedding;
  const image = new Uint8Array();
  const opts: PoseGuardOptions = { signal: new AbortController().signal };
  const capture: PoseGuardCapture = async (
    prompt: PoseGuardPrompt,
    signal: AbortSignal,
  ) => {
    const first: PoseGuardTarget = prompt.targets[0];
    const pitch: number = first.targetPitch;
    const yaw: number = first.targetYaw;
    const expiry: number = prompt.expiresAt;
    const remaining: number = prompt.captureTimeoutMs;
    signal.throwIfAborted();
    void [pitch, yaw, expiry, remaining];
    const images: PoseGuardImages = {
      centralPng: image,
      captures: [image, image, image],
    };
    // Only the capture tuple is readonly; the page may replace either image set.
    images.centralPng = image;
    images.captures = [image, image, image];
    return images;
  };
  const enrolled: SelfieEnrollmentResult =
    await walletkit.enrollSelfieWithPoseGuard(
      "{}",
      "0x1f",
      new Uint8Array(32),
      capture,
      opts,
    );
  if (enrolled.status === "success") {
    const bundle: SelfieEnrollmentBundle = enrolled.enrollment;
    const enrollmentField: SelfieEnrollmentField = bundle.fields[0];
    const field: string = enrollmentField.value;
    const fieldMap: Record<string, string> = bundle.fields[0];
    void fieldMap;
    const attestation: string = bundle.attestationHeader;
    const pcp: Uint8Array = bundle.encryptedCustody;
    void [field, attestation, pcp];
  } else {
    const failure: SelfieCaptureFailure = enrolled;
    const reason: SelfieFailure = failure;
    if (reason.reason === "challenge") {
      const index: number = reason.index;
      const challengeReason: SelfieChallengeFailure = reason.challengeReason;
      void [index, challengeReason];
    }
  }
  // @ts-expect-error exactly three pose captures are required
  const incomplete: PoseGuardImages["captures"] = [image, image];
  // @ts-expect-error pose images must be byte arrays
  const invalid: PoseGuardImages["captures"] = [image, "image", image];
  // @ts-expect-error the standalone export stays internal
  void walletkit.enrollWithPoseGuard;
  // @ts-expect-error the WASM callback bridge stays internal
  void walletkit.runPoseGuardEnrollment;
  // @ts-expect-error the app supplies images through the capture callback
  await walletkit.enrollSelfieWithPoseGuard("{}", "0x1f", new Uint8Array(32), [
    image,
    image,
    image,
  ]);
  void [incomplete, invalid];
  const now = 1n;
  const keys = await walletkit.StorageKeys.fromBytes(new Uint8Array(32));
  const paths = await walletkit.StoragePaths.fromRoot("/walletkit/account");
  const store = await walletkit.CredentialStore.new(paths, keys);
  const added: bigint = await store.mergeVaultFromBackup(new Uint8Array());
  const artifacts = await walletkit.EmbeddedZkArtifacts.new();
  const authenticator: Authenticator =
    await walletkit.Authenticator.initWithDefaults(
      new Uint8Array(32),
      undefined,
      "staging",
      "eu",
      artifacts,
      store,
    );
  const leafIndex: bigint = await authenticator.leafIndex();
  const records: CredentialRecord[] = await store.listCredentials(
    undefined,
    now,
  );
  const factor = await authenticator.generateCredentialBlindingFactorRemote(1n);
  const factorHex: string = await factor.toHexString();
  const credential = await walletkit.Credential.fromBytes(new Uint8Array());
  const claims = await credential.claims();
  const firstClaim: string = await claims[0].toHexString();
  const fetched = await store.fetchCredential(1n, now);
  const expiresAt: bigint | undefined = await fetched?.expiresAt();
  const credentialId: bigint = await store.storeCredential(
    credential,
    factor,
    1n,
    undefined,
    now,
  );
  const query = await (
    await walletkit.ActivityQuery.new()
  ).withIssuerSchemaIds([1n, 2n]);
  const activity = await store.listActivities(query, 10, 0);
  const challengeId: string | undefined = activity[0]?.challengeId;
  await store.recordActivity(
    {
      rpId: 1n,
      appIdentifier: "app_test",
      clientId: "session",
      protocol: 4,
      outcome: "completed",
      issuerSchemaIds: [],
      challengeId,
    },
    now,
  );
  const registration =
    await walletkit.InitializingAuthenticator.registerWithDefaults(
      new Uint8Array(32),
      undefined,
      "staging",
      "us",
      undefined,
    );
  const status: RegistrationStatus = await registration.pollStatus();
  // Variants with the same payload share one member, so the tag can move between them.
  const pending: RegistrationStatus = { state: "queued" };
  pending.state = "batching";
  const mined: GatewayRequestStatus = { state: "submitted", txHash: "0x" };
  mined.state = "finalized";
  const rejected: SelfieFailure = { reason: "invalid_image" };
  rejected.reason = "quality_rejected";
  void [pending, mined, rejected];
  const request = await walletkit.ProofRequest.fromJson("{}");
  const params: EmbeddingSimilarityRequest | undefined =
    await request.embeddingSimilarity();
  const matches: boolean = await request.matchesChallenge(image);
  const schema: bigint = await authenticator.embeddingSimilarityCredential(
    request,
    now,
  );
  const liveCapture: LabeledInput = { label: "live_frame", data: image };
  const share: FaceAmpcShare = { version: "1", shareData: "AA==" };
  const selfie: SelfieCheckEnrollment = {
    embeddings: [],
    captureId: "id",
    capturedAt: now,
    shares: [share, share, share],
  };
  const binding: CredentialImageBinding = {
    kind: "selfieCheck",
    enrollment: selfie,
  };
  const inputs: EmbeddingSimilarityInputs = {
    credentialImage: image,
    binding,
    liveCapture,
    evidence: [],
    challenge: image,
  };
  const release: FlamingoRelease = {
    iss: "https://engines.example.com",
    metadataJson: image,
    releaseHash: new Uint8Array(32),
  };
  const attempt: FlamingoAttempt =
    await authenticator.buildEmbeddingSimilarityRequest(
      request,
      inputs,
      release,
      factor,
      now,
    );
  const expiry: bigint = await attempt.expiresAt();
  attempt.free();
  inputs.binding = { kind: "orb", hashesJson: image };
  // @ts-expect-error captures must contain bytes
  inputs.liveCapture.data = "image";
  void [params, matches, schema, expiry];
  await authenticator.setNullifierReuseWhitelist(["rp_000000000000002a"]);
  const response = await authenticator.generateProof(request);
  const responseJson: string = await response.toJson();
  const ownershipProof: Uint8Array = await authenticator.proveCredentialSub(
    factor,
    factor,
    factor,
    factor,
  );
  const recovery = await walletkit.recoveryDataFromSeed(new Uint8Array(32));
  const address: string = recovery.authenticatorAddress;
  const redacted: string = await walletkit.sanitizeHexSecrets("0x00");
  await walletkit.emitLog("warn", "logging works");
  factor.free();
  const stopped: boolean = walletkit.isStopped();
  await walletkit.close();
  walletkit.terminate();

  // @ts-expect-error not an export of the module
  void walletkit.Authenticator.missing;
  // @ts-expect-error not an `Environment`
  await walletkit.pohRecoveryAgentAddress("moon");
  // @ts-expect-error not a `LogLevel`
  await walletkit.emitLog("loud", "message");
  // @ts-expect-error wasm-bindgen internals are not part of the API
  void walletkit.FieldElement.__wrap;
  // @ts-expect-error the worker runs module setup itself
  void walletkit.initializePersistentStorage;
  // @ts-expect-error `free` is synchronous and not a remote call
  await factor.free().then(() => {});
  // @ts-expect-error records are plain data, not proxies
  recovery.free();

  return {
    added,
    leafIndex,
    records,
    factorHex,
    firstClaim,
    expiresAt,
    credentialId,
    activity,
    challengeId,
    status,
    responseJson,
    ownershipProof,
    address,
    redacted,
    stopped,
  };
}
