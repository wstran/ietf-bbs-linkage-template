import { ProofGen, G1, Fr, hashToScalar } from '../crypto/core.js';
import { VerifiableCredential, VerifiablePresentation } from '../types.js';
import { AgePredicateCircuit } from '../circuits/AgePredicate.js';
import { NationalityPredicateCircuit } from '../circuits/NationalityPredicate.js';
import { hexToBytes, utf8ToBytes, bytesToHex } from '@noble/hashes/utils.js';
import { DST, VC_CONTEXT_V2, IETF_BBS_PROOF_TYPES } from '../consts.js';

export type LinkageConfig =
    | { type: 'AGE_GTE', index: number, minAge: number }
    | { type: 'NATIONALITY_IN', index: number, whitelist: string[] };

export class Holder {
    public async deriveProof(
        vc: VerifiableCredential,
        issuerPk: any,
        discloseIndices: number[],
        linkageConfigs: LinkageConfig[]
    ): Promise<VerifiablePresentation> {
        // 1. Parse Credential to Scalars
        const subject = vc.credentialSubject;
        const messages = [
            hashToScalar(utf8ToBytes(subject.id), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.name), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(String(subject.age)), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.gender), DST.MAP_MSG),
            hashToScalar(utf8ToBytes(subject.nationality), DST.MAP_MSG), // Index 4
        ];

        // 2. Parse Signature
        const [aHex, eHex] = vc.proof.signatureValue.split(':');
        const sig = {
            A: G1.Point.fromBytes(hexToBytes(aHex)),
            e: BigInt('0x' + eHex)
        };

        // 3. Generate BBS Proof + Linkage Commitments
        const linkageIndices = linkageConfigs.map(c => c.index);
        const result = ProofGen(
            issuerPk,
            sig,
            messages,
            discloseIndices,
            linkageIndices
        );

        console.log("ProofGen result:", result);

        // 4. Generate Circuit Proofs (for each linkage)
        const circuitProofs = [];
        for (const config of linkageConfigs) {
            const idx = config.index;
            const commitment = result.proof.C_exts[idx];
            const r_link = result.witnesses.r_links[idx];

            let proof;
            if (config.type === 'AGE_GTE') {
                // Assuming index points to age field
                const rawValue = BigInt(subject.age);
                proof = await AgePredicateCircuit.prove(commitment, rawValue, r_link, config.minAge);
            } else if (config.type === 'NATIONALITY_IN') {
                // Assuming index points to nationality field
                const rawValue = subject.nationality;
                proof = await NationalityPredicateCircuit.prove(commitment, rawValue, r_link, config.whitelist);
            } else {
                throw new Error("Unknown predicate type");
            }

            circuitProofs.push(proof);
        }

        // 5. Encode Proof
        const proofValue = {
            A_bar: bytesToHex(result.proof.A_bar.toBytes(true)),
            T_bbs: bytesToHex(result.proof.T_bbs.toBytes(true)),
            T_links: Object.fromEntries(
                Object.entries(result.proof.T_links).map(([k, v]) => [k, bytesToHex(v.toBytes(true))])
            ),
            C_exts: Object.fromEntries(
                Object.entries(result.proof.C_exts).map(([k, v]) => [k, bytesToHex(v.toBytes(true))])
            ),
            responses: {
                e: result.proof.responses.e.toString(16),
                r_links: Object.fromEntries(
                    Object.entries(result.proof.responses.r_links).map(([k, v]) => [k, v.toString(16)])
                ),
                msgs: Object.fromEntries(
                    Object.entries(result.proof.responses.msgs).map(([k, v]) => [k, v.toString(16)])
                )
            }
        };

        return {
            "@context": [VC_CONTEXT_V2],
            type: ["VerifiablePresentation"],
            verifiableCredential: [vc],
            proof: {
                type: IETF_BBS_PROOF_TYPES.PRESENTATION,
                created: new Date().toISOString(),
                nonce: "random-nonce-123",
                challenge: result.proof.challenge.toString(16),
                proofValue,
                circuitProofs,
                disclosedIndices: discloseIndices
            }
        };
    }
}
