import { VC_CONTEXT_V2, IETF_BBS_PROOF_TYPES } from './consts.js';

export interface CircuitProof {
    commitment: Uint8Array;
    predicateType: 'AGE_RANGE' | 'NATIONALITY_MEMBERSHIP';
    predicateParams: string;
    isValid: boolean;
    signature: Uint8Array;
}

export type CredentialSchema = {
    id: string;
    name: string;
    age: number;
    gender: string;
    nationality: string;
};

export type VerifiableCredential = {
    "@context": [typeof VC_CONTEXT_V2];
    type: string[];
    credentialSubject: CredentialSchema;
    proof: {
        type: typeof IETF_BBS_PROOF_TYPES.SIGNATURE;
        created: string;
        verificationMethod: string; // Issuer PK Key ID
        signatureValue: string;     // Hex of (A, e)
    };
};

export type VerifiablePresentation = {
    "@context": [typeof VC_CONTEXT_V2];
    type: string[];
    verifiableCredential: VerifiableCredential[];
    proof: {
        type: typeof IETF_BBS_PROOF_TYPES.PRESENTATION;
        created: string;
        nonce: string;
        challenge: string; // Hex Scalar
        proofValue: {
            A_bar: string;  // Hex
            T_bbs: string;  // Hex
            // Multiple Linkages support
            T_links: Record<number, string>; // Index -> Hex(T_link)
            C_exts: Record<number, string>;  // Index -> Hex(C_ext)
            responses: {
                e: string;  // Hex
                r_links: Record<number, string>; // Index -> Hex(r_link)
                msgs: Record<number, string>; // Index -> Hex(msg)
            };
        };
        // Multiple Circuit Proofs
        circuitProofs: CircuitProof[];
        disclosedIndices: number[];
    };
};
