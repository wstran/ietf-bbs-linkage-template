import { Fr, G1, hashToScalar } from '../crypto/core.js';
import { DST } from '../consts.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { CircuitProof } from '../types.js';

/**
 * NationalityPredicateCircuit (JS Simulation)
 *
 * Corresponds to: src/circuits/nationality_predicate.circom
 */

// Simulating a Trusted Setup Keypair for the Circuit
const CIRCUIT_SECRET = sha256(new Uint8Array([1, 2, 3, 4, 5, 6])); // Different setup

function signCircuitOutput(data: Uint8Array): Uint8Array {
    return sha256(concatBytes(CIRCUIT_SECRET, data));
}

export class NationalityPredicateCircuit {
    static async prove(
        commitment: typeof G1.Point.BASE, // C_ext
        rawNationality: string,           // Private Witness (e.g., "vietnam")
        r: bigint,                        // Private Randomness
        whitelist: string[]               // Public Policy (e.g., ["vietnam", "japan"])
    ): Promise<CircuitProof> {
        // --- CONSTRAINT 1: Commitment Integrity (Binding Check) ---
        // BBS signs hashToScalar(nationality).
        const scalarNationality = hashToScalar(utf8ToBytes(rawNationality), DST.MAP_MSG);

        const G_L = G1.Point.BASE;
        const H_L = G1.hashToCurve(DST.LINKAGE);
        const calculatedC = G_L.multiply(scalarNationality).add(H_L.multiply(r));

        if (!calculatedC.equals(commitment)) {
            throw new Error("Nationality Circuit Error: Commitment binding failed!");
        }

        // --- CONSTRAINT 2: Set Membership Check ---
        // Check if rawNationality is in whitelist
        // Note: We compare normalized strings (lowercase) as typically done in data normalization
        const normalizedWitness = rawNationality.toLowerCase();
        const normalizedWhitelist = whitelist.map(w => w.toLowerCase());

        if (!normalizedWhitelist.includes(normalizedWitness)) {
            throw new Error(`Nationality Circuit Error: '${rawNationality}' not in whitelist [${whitelist}]`);
        }

        // --- PROOF GENERATION ---
        const commBytes = commitment.toBytes(true);
        // In real circuit, we'd hash the whitelist into the proof. Here we just sign the commitment + predicate ID
        const proofData = concatBytes(commBytes, utf8ToBytes("NATIONALITY_MEMBERSHIP"));
        const proofSig = signCircuitOutput(proofData);

        return {
            commitment: commBytes,
            predicateType: 'NATIONALITY_MEMBERSHIP',
            predicateParams: JSON.stringify(whitelist),
            isValid: true,
            signature: proofSig
        };
    }

    static async verify(
        proof: CircuitProof,
        commitment: typeof G1.Point.BASE,
        whitelist: string[] // We verify against the expected whitelist
    ): Promise<boolean> {
        // 0. Type Check
        if (proof.predicateType !== 'NATIONALITY_MEMBERSHIP') return false;
        if (proof.predicateParams !== JSON.stringify(whitelist)) {
            console.log("❌ Circuit Verify: Whitelist mismatch");
            return false;
        }

        // 1. Verify Public Inputs
        if (!commitment.equals(G1.Point.fromBytes(proof.commitment))) return false;

        // 2. Verify "Snark" Validity
        const commBytes = commitment.toBytes(true);
        const expectedData = concatBytes(commBytes, utf8ToBytes("NATIONALITY_MEMBERSHIP"));
        const expectedSig = signCircuitOutput(expectedData);

        if (proof.signature.length !== expectedSig.length) return false;
        for (let i = 0; i < proof.signature.length; i++) {
            if (proof.signature[i] !== expectedSig[i]) return false;
        }

        return proof.isValid;
    }
}
