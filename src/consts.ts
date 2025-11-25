import { utf8ToBytes } from '@noble/hashes/utils.js';

export const DST = {
    H2S: utf8ToBytes('BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2S_v01'),
    MAP_MSG: utf8ToBytes('BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_MAP_MSG_TO_SCALAR_v01'),
    GENERATOR: utf8ToBytes('BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_MESSAGE_GENERATOR_01'),
    E_GEN: utf8ToBytes('BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_E_GENERATION_v01'),
    LINKAGE: utf8ToBytes('BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_LINKAGE_BASE_v01')
};

export const VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2";

export const IETF_BBS_PROOF_TYPES = {
    SIGNATURE: "BbsIetfSignature2023",
    PRESENTATION: "BbsIetfBoundSignatureProof2023"
} as const;


