import { VerifyProof, G1 } from '../crypto/core.js';
import { VerifiablePresentation } from '../types.js';
import { AgePredicateCircuit } from '../circuits/AgePredicate.js';
import { NationalityPredicateCircuit } from '../circuits/NationalityPredicate.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { LinkageConfig } from './holder.js';

export class Verifier {
    public async verifyPresentation(
        vp: VerifiablePresentation,
        issuerPk: any,
        disclosedMessages: { [key: number]: bigint },
        linkageConfigs: LinkageConfig[]
    ): Promise<boolean> {
        console.log("--> Verifier: Starting Verification...");
        const p = vp.proof;
        const pv = p.proofValue;

        // 1. Decode Proof
        const proofStruct = {
            A_bar: G1.Point.fromBytes(hexToBytes(pv.A_bar)),
            T_bbs: G1.Point.fromBytes(hexToBytes(pv.T_bbs)),
            T_links: Object.fromEntries(
                Object.entries(pv.T_links).map(([k, v]) => [Number(k), G1.Point.fromBytes(hexToBytes(v as string))])
            ),
            C_exts: Object.fromEntries(
                Object.entries(pv.C_exts).map(([k, v]) => [Number(k), G1.Point.fromBytes(hexToBytes(v as string))])
            ),
            challenge: BigInt('0x' + p.challenge),
            responses: {
                e: BigInt('0x' + pv.responses.e),
                r_links: Object.fromEntries(
                    Object.entries(pv.responses.r_links).map(([k, v]) => [Number(k), BigInt('0x' + (v as string))])
                ),
                msgs: Object.fromEntries(
                    Object.entries(pv.responses.msgs).map(([k, v]) => [Number(k), BigInt('0x' + (v as string))])
                )
            },
            disclosureIndices: p.disclosedIndices,
            linkageIndices: linkageConfigs.map(c => c.index)
        };

        // 2. Verify BBS + Linkage Integrity
        console.log("    [1/2] Verifying BBS Signature & Linkage Commitments...");
        const isBbsValid = VerifyProof(
            issuerPk,
            proofStruct,
            disclosedMessages
        );

        if (!isBbsValid) {
            console.log("❌ BBS/Linkage Verification Failed");
            return false;
        }
        console.log("    ✅ BBS Signature & Linkages OK.");

        // 3. Verify Circuit Predicates
        console.log("    [2/2] Verifying Circuit Predicates...");

        for (let i = 0; i < p.circuitProofs.length; i++) {
            const circuitProof = p.circuitProofs[i];
            const config = linkageConfigs[i];
            const commitment = proofStruct.C_exts[config.index];
            let isValid = false;

            if (config.type === 'AGE_GTE') {
                isValid = await AgePredicateCircuit.verify(
                    circuitProof,
                    commitment,
                    config.minAge
                );
                if (isValid) console.log(`    ✅ Circuit: Age >= ${config.minAge} (Index ${config.index}) OK.`);
            } else if (config.type === 'NATIONALITY_IN') {
                isValid = await NationalityPredicateCircuit.verify(
                    circuitProof,
                    commitment,
                    config.whitelist
                );
                if (isValid) console.log(`    ✅ Circuit: Nationality in [${config.whitelist}] (Index ${config.index}) OK.`);
            }

            if (!isValid) {
                console.log(`❌ Circuit Verification Failed for index ${config.index}`);
                return false;
            }
        }

        return true;
    }
}
