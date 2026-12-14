/** Glow Key Registry program id (feature-gated on mainnet). */
export const GLOW_REGISTRY_PROGRAM_ID =
  "GLowReg1stry1111111111111111111111111111111";

export const GLOW_TREASURY =
  "63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE";

export const SchemeId = {
  Ed25519: 0,
  Falcon512: 1,
  Mldsa44: 2,
  AxOts: 3,
  AxXmss: 4,
} as const;

export type SchemeId = (typeof SchemeId)[keyof typeof SchemeId];

export const REGISTER_DOMAIN = "glow-register-v1";
export const HKDF_FALCON = "glow-pq-falcon-512-v1";
export const HKDF_MLDSA = "glow-pq-mldsa-44-v1";
/** FIPS 204 ML-DSA-44 public key length (bytes). */
export const MLDSA44_PK_LEN = 1312;

export function schemeBit(id: SchemeId): number {
  return 1 << id;
}

export function recommendMigration(schemes: number): string {
  const falcon = (schemes & schemeBit(SchemeId.Falcon512)) !== 0;
  const mldsa = (schemes & schemeBit(SchemeId.Mldsa44)) !== 0;
  if (!falcon && !mldsa) {
    return "Register Falcon-512 (and optionally ML-DSA-44) before 31 March 2027.";
  }
  if (falcon && mldsa) return "Both recovery schemes registered. No action.";
  if (falcon) return "Falcon-512 registered. Optional: add ML-DSA-44 for agility.";
  return "Partial registry. Register Falcon-512.";
}

export function registrySeeds(owner: Uint8Array): [Uint8Array, Uint8Array] {
  return [new TextEncoder().encode("glow-registry"), owner];
}
