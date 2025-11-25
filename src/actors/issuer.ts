import { KeyGen, Sign, G2, Fr, i2osp, hashToScalar } from '../crypto/core.js';
import { VerifiableCredential, CredentialSchema } from '../types.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { DST, VC_CONTEXT_V2, IETF_BBS_PROOF_TYPES } from '../consts.js';

export class Issuer {
    public readonly pk: typeof G2.Point.BASE;
    public readonly sk: bigint;
    public readonly id: string;

    constructor() {
        const keys = KeyGen();
        this.pk = keys.pk;
        this.sk = keys.sk;
        this.id = "did:issuer:1";
    }

    public issueCredential(subject: CredentialSchema): VerifiableCredential {
        // 1. Map JSON to Scalars
        // Index 0: id
        // Index 1: name
        // Index 2: age
        // Index 3: gender
        // Index 4: nationality
        const messages = [
            hashToScalar(utf8ToBytes(subject.id), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.name), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(String(subject.age)), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.gender), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.nationality), DST.MAP_MSG),
        ];

        // 2. Sign
        const sig = Sign(this.sk, messages);

        // 3. Encode Signature
        const sigHex = bytesToHex(sig.A.toBytes(true)) + ":" + sig.e.toString(16);

        return {
            "@context": [VC_CONTEXT_V2],
            type: ["VerifiableCredential"],
            credentialSubject: subject,
            proof: {
                type: IETF_BBS_PROOF_TYPES.SIGNATURE,
                created: new Date().toISOString(),
                verificationMethod: this.id + "#key-1",
                signatureValue: sigHex
            }
        };
    }
}
