import crypto from "node:crypto";
import fs from "node:fs";

const SIGNATURE_TYPE = "atteguard.signature.v1";
const VERIFICATION_TYPE = "atteguard.signature_verification.v1";
const SIGNER_ID_RE = /^[a-z][a-z0-9._:-]{2,96}$/;
const PAYLOAD_TYPE_RE = /^[a-z][a-z0-9._-]{2,80}$/;
const MAX_CANONICAL_PAYLOAD_BYTES = 1024 * 1024;

function sameFileIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

function closeFd(fd) {
  if (fd !== undefined) {
    try { fs.closeSync(fd); } catch {}
  }
}

function openRegularFileBoundToPath(filePath, codes) {
  let preStat;
  try {
    preStat = fs.lstatSync(filePath);
  } catch {
    return { ok: false, code: codes.missing };
  }
  if (preStat.isSymbolicLink()) return { ok: false, code: codes.symlink };
  if (!preStat.isFile()) return { ok: false, code: codes.notFile };

  let fd;
  try {
    fd = fs.openSync(filePath, "r");
    const postStat = fs.fstatSync(fd);
    if (!postStat.isFile()) {
      closeFd(fd);
      return { ok: false, code: codes.notFile };
    }
    if (!sameFileIdentity(preStat, postStat)) {
      closeFd(fd);
      return { ok: false, code: codes.identityChanged };
    }
    return { ok: true, fd, stat: postStat };
  } catch {
    closeFd(fd);
    return { ok: false, code: codes.unavailable };
  }
}

// --- Payload canonicalization ----------------------------------------------

export function validatePayloadType(payloadType) {
  if (typeof payloadType !== "string" || !PAYLOAD_TYPE_RE.test(payloadType)) {
    return { ok: false, code: "payload_type_invalid" };
  }
  return { ok: true };
}

function canonicalJsonError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

export function canonicalJson(value, state = { seen: new WeakSet() }) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      const error = new Error("non-finite number cannot be canonicalized");
      error.code = "canonicalization_invalid_number";
      throw error;
    }
    return JSON.stringify(value);
  }
  if (typeof value === "object") {
    if (state.seen.has(value)) {
      throw canonicalJsonError("canonical_json_cycle", "cyclic value cannot be canonicalized");
    }
    state.seen.add(value);
    try {
      if (Array.isArray(value)) {
        const serialized = value.map((entry) => {
          if (entry === undefined || typeof entry === "function" || typeof entry === "symbol") {
            return "null";
          }
          return canonicalJson(entry, state);
        });
        return `[${serialized.join(",")}]`;
      }
      const keys = Object.keys(value)
        .filter((key) => {
          const val = value[key];
          return val !== undefined && typeof val !== "function" && typeof val !== "symbol";
        })
        .sort();
      return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key], state)}`).join(",")}}`;
    } finally {
      state.seen.delete(value);
    }
  }
  const error = new Error("unsupported JSON value");
  error.code = "canonicalization_unsupported_type";
  throw error;
}

/**
 * Loads a payload file as canonicalized bytes: JSON payloads get key-sorted
 * canonical serialization so semantically-identical payloads sign/verify
 * identically regardless of source formatting; non-JSON payloads sign their
 * raw bytes. Symlinked payload paths are rejected.
 */
export function loadCanonicalPayload(payloadPath, { maxBytes = MAX_CANONICAL_PAYLOAD_BYTES } = {}) {
  if (typeof payloadPath !== "string" || payloadPath.length === 0) {
    return { ok: false, code: "payload_path_required" };
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    return { ok: false, code: "payload_size_limit_invalid" };
  }
  const opened = openRegularFileBoundToPath(payloadPath, {
    missing: "payload_unavailable",
    symlink: "payload_symlink_rejected",
    notFile: "payload_not_file",
    identityChanged: "payload_identity_changed",
    unavailable: "payload_unavailable"
  });
  if (!opened.ok) return { ok: false, code: opened.code };
  if (opened.stat.size > maxBytes) {
    closeFd(opened.fd);
    return { ok: false, code: "payload_too_large", byte_length: opened.stat.size, max_bytes: maxBytes };
  }

  let raw;
  try {
    const buf = Buffer.alloc(opened.stat.size);
    const bytesRead = fs.readSync(opened.fd, buf, 0, opened.stat.size, 0);
    if (bytesRead > maxBytes) {
      return { ok: false, code: "payload_too_large", byte_length: bytesRead, max_bytes: maxBytes };
    }
    raw = buf.subarray(0, bytesRead);
  } catch {
    return { ok: false, code: "payload_unavailable" };
  } finally {
    closeFd(opened.fd);
  }

  try {
    const parsed = JSON.parse(raw.toString("utf8"));
    const canonical = canonicalJson(parsed);
    if (Buffer.byteLength(canonical) > maxBytes) {
      return { ok: false, code: "payload_too_large", byte_length: Buffer.byteLength(canonical), max_bytes: maxBytes };
    }
    return {
      ok: true,
      canonical_bytes: Buffer.from(canonical, "utf8"),
      byte_length: Buffer.byteLength(canonical),
      canonicalization: "json_canonical_v1",
    };
  } catch {
    return {
      ok: true,
      canonical_bytes: raw,
      byte_length: raw.length,
      canonicalization: "raw_bytes_v1",
    };
  }
}

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function buildSigningBytes({ payloadType, payloadDigest, canonicalBytes }) {
  const header = [
    "atteguard.signature.payload.v1",
    `payload_type=${payloadType}`,
    "digest_algorithm=sha256",
    `payload_digest=${payloadDigest}`,
    "",
  ].join("\n");
  return Buffer.concat([Buffer.from(header, "utf8"), canonicalBytes]);
}

// --- Keys --------------------------------------------------------------

function readKeyFile(keyFile) {
  if (!keyFile) return null;
  const opened = openRegularFileBoundToPath(keyFile, {
    missing: "private_key_unavailable",
    symlink: "private_key_symlink_rejected",
    notFile: "private_key_not_file",
    identityChanged: "private_key_identity_changed",
    unavailable: "private_key_unavailable"
  });
  if (!opened.ok) return null;
  try {
    return fs.readFileSync(opened.fd, "utf8");
  } catch {
    return null;
  } finally {
    closeFd(opened.fd);
  }
}

export function publicKeyFingerprint(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return `sha256:${sha256Hex(der)}`;
}

/**
 * Loads a signing key from explicit values the caller supplies — never
 * from ambient environment variables atteguard would have to guess the
 * names of. Each consuming tool already knows its own env var
 * conventions; it's the caller's job to read WAYLINE_SIGNING_PRIVATE_KEY_PEM
 * (or whatever it's called) and pass the value in.
 */
export function loadSigningKey({ signerId, privateKeyPem, privateKeyFile } = {}) {
  if (!SIGNER_ID_RE.test(signerId || "")) {
    return { ok: false, code: "signer_id_invalid" };
  }

  const pem = privateKeyPem || readKeyFile(privateKeyFile);
  if (!pem) return { ok: false, code: "signer_private_key_unavailable" };

  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(pem);
  } catch {
    return { ok: false, code: "signer_private_key_invalid" };
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    return { ok: false, code: "signer_algorithm_unsupported" };
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const publicPem = publicKey.export({ type: "spki", format: "pem" });
  const keyId = publicKeyFingerprint(publicKey);

  return { ok: true, signerId, privateKey, publicKey, publicPem, keyId };
}

// --- Sign / verify ----------------------------------------------------------

export function signPayload({ payloadPath, payloadType, signerId, privateKeyPem, privateKeyFile, maxPayloadBytes, now = new Date() }) {
  const typeValidation = validatePayloadType(payloadType);
  if (!typeValidation.ok) return unavailableSignature(typeValidation.code, {}, now);

  const payload = loadCanonicalPayload(payloadPath, maxPayloadBytes === undefined ? {} : { maxBytes: maxPayloadBytes });
  if (!payload.ok) return unavailableSignature(payload.code, { payloadType, payload }, now);

  const key = loadSigningKey({ signerId, privateKeyPem, privateKeyFile });
  if (!key.ok) return unavailableSignature(key.code, { payloadType, payload }, now);

  const payloadDigest = sha256Hex(payload.canonical_bytes);
  const signingBytes = buildSigningBytes({ payloadType, payloadDigest, canonicalBytes: payload.canonical_bytes });
  const signatureValue = crypto.sign(null, signingBytes, key.privateKey).toString("base64url");

  return {
    ok: true,
    type: SIGNATURE_TYPE,
    schema_version: 1,
    status: "signed",
    reason_codes: [],
    payload: payloadSummary(payloadType, payload),
    signature: {
      algorithm: "ed25519",
      encoding: "base64url",
      value: signatureValue,
    },
    signer: {
      signer_id: key.signerId,
      key_id: key.keyId,
      algorithm: "ed25519",
      public_key: {
        format: "spki_pem",
        value: key.publicPem,
      },
    },
    created_at: now.toISOString(),
  };
}

/**
 * Verifies a signature packet against a payload file.
 *
 * `expectedPublicKeyPem` is REQUIRED and has no fallback: the caller must
 * supply the public key it independently trusts for this signer, from its
 * own trust store/config. Verification never derives the "expected" key
 * from `signaturePacket.signer.public_key` — that field is carried in the
 * packet only for portability/debugging, and is never used for the actual
 * crypto.verify() call. Deriving trust from the same untrusted packet
 * being verified would let anyone generate their own keypair, sign
 * whatever they want, and embed their own public key as if it were
 * authoritative; requiring an independently-supplied expected key closes
 * that off structurally rather than by convention.
 */
export function verifyPayloadSignature({ signaturePacket, payloadPath, expectedPublicKeyPem, maxPayloadBytes, now = new Date() }) {
  if (typeof expectedPublicKeyPem !== "string" || expectedPublicKeyPem.trim().length === 0) {
    return verificationPacket({ status: "fail", reasonCodes: ["expected_public_key_required"], now });
  }

  const packetValidation = validateSignaturePacketShape(signaturePacket);
  if (!packetValidation.ok) {
    return verificationPacket({ status: "fail", reasonCodes: [packetValidation.code], now });
  }

  let trustedPublicKey;
  try {
    trustedPublicKey = crypto.createPublicKey(expectedPublicKeyPem);
  } catch {
    return verificationPacket({ status: "fail", reasonCodes: ["expected_public_key_invalid"], now });
  }
  if (trustedPublicKey.asymmetricKeyType !== "ed25519") {
    return verificationPacket({ status: "fail", reasonCodes: ["expected_public_key_algorithm_unsupported"], now });
  }
  const trustedKeyId = publicKeyFingerprint(trustedPublicKey);

  const payloadType = signaturePacket.payload.type;
  const payload = loadCanonicalPayload(payloadPath, maxPayloadBytes === undefined ? {} : { maxBytes: maxPayloadBytes });
  if (!payload.ok) {
    return verificationPacket({ status: "unavailable", reasonCodes: [payload.code], signaturePacket, now });
  }

  const computedDigest = sha256Hex(payload.canonical_bytes);
  const claimedDigest = signaturePacket.payload.digest.value;
  const reasonCodes = [];
  if (computedDigest !== claimedDigest) reasonCodes.push("payload_digest_mismatch");
  if (payload.canonicalization !== signaturePacket.payload.canonicalization) {
    reasonCodes.push("payload_canonicalization_mismatch");
  }
  if (signaturePacket.signer.key_id !== trustedKeyId) {
    reasonCodes.push("signer_key_mismatch");
  }

  let cryptoOk = false;
  if (reasonCodes.length === 0) {
    try {
      const signingBytes = buildSigningBytes({
        payloadType,
        payloadDigest: claimedDigest,
        canonicalBytes: payload.canonical_bytes,
      });
      cryptoOk = crypto.verify(
        null,
        signingBytes,
        trustedPublicKey,
        Buffer.from(signaturePacket.signature.value, "base64url"),
      );
    } catch {
      reasonCodes.push("signature_verification_failed");
    }
  }
  if (reasonCodes.length === 0 && !cryptoOk) reasonCodes.push("signature_verification_failed");

  return verificationPacket({
    status: reasonCodes.length === 0 ? "pass" : "fail",
    reasonCodes,
    signaturePacket,
    payload,
    computedDigest,
    trustedKeyId,
    now,
  });
}

export function parseSignaturePacket(text) {
  try {
    return { ok: true, packet: JSON.parse(text) };
  } catch {
    return { ok: false, code: "signature_json_malformed" };
  }
}

function validateSignaturePacketShape(packet) {
  if (!packet || typeof packet !== "object") return { ok: false, code: "signature_packet_malformed" };
  if (packet.type !== SIGNATURE_TYPE) return { ok: false, code: "signature_type_invalid" };
  if (packet.status !== "signed") return { ok: false, code: "signature_status_invalid" };
  if (packet.signature?.algorithm !== "ed25519") return { ok: false, code: "signature_algorithm_unsupported" };
  if (packet.signature?.encoding !== "base64url" || typeof packet.signature?.value !== "string") {
    return { ok: false, code: "signature_value_invalid" };
  }
  if (packet.payload?.digest?.algorithm !== "sha256" || typeof packet.payload?.digest?.value !== "string") {
    return { ok: false, code: "signature_payload_digest_invalid" };
  }
  if (validatePayloadType(packet.payload?.type).ok !== true) return { ok: false, code: "payload_type_invalid" };
  if (!["json_canonical_v1", "raw_bytes_v1"].includes(packet.payload?.canonicalization)) {
    return { ok: false, code: "payload_canonicalization_unsupported" };
  }
  if (typeof packet.signer?.key_id !== "string" || !packet.signer.key_id) {
    return { ok: false, code: "signature_signer_metadata_invalid" };
  }
  return { ok: true };
}

function unavailableSignature(code, details, now) {
  return {
    ok: false,
    type: SIGNATURE_TYPE,
    schema_version: 1,
    status: "unavailable",
    reason_codes: [code],
    payload: details.payload ? payloadSummary(details.payloadType, details.payload) : null,
    signature: null,
    signer: null,
    created_at: now.toISOString(),
  };
}

function payloadSummary(payloadType, payload) {
  return {
    type: payloadType,
    digest: { algorithm: "sha256", value: sha256Hex(payload.canonical_bytes) },
    canonicalization: payload.canonicalization,
    byte_length: payload.byte_length,
  };
}

function verificationPacket({ status, reasonCodes, signaturePacket = null, payload = null, computedDigest = null, trustedKeyId = null, now }) {
  return {
    ok: status === "pass",
    type: VERIFICATION_TYPE,
    schema_version: 1,
    status,
    reason_codes: reasonCodes,
    payload: signaturePacket?.payload
      ? {
          type: signaturePacket.payload.type,
          expected_digest: signaturePacket.payload.digest,
          observed_digest: computedDigest ? { algorithm: "sha256", value: computedDigest } : null,
          canonicalization: payload?.canonicalization ?? signaturePacket.payload.canonicalization,
        }
      : null,
    signer: signaturePacket
      ? {
          claimed_key_id: signaturePacket.signer?.key_id ?? null,
          trusted_key_id: trustedKeyId,
        }
      : null,
    verified_at: now.toISOString(),
  };
}
