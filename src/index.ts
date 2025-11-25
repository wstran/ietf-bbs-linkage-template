import { Issuer } from './actors/issuer.js';
import { Holder, LinkageConfig } from './actors/holder.js';
import { Verifier } from './actors/verifier.js';
import { hashToScalar } from './crypto/core.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { DST } from './consts.js';

async function main() {
    console.log("============================================================");
    console.log("🚀  IETF BBS SIGNATURES WITH ZK-LINKAGE & MULTI-PREDICATE DEMO");
    console.log("============================================================");
    console.log("Scenario: Prove Age >= 18 AND Nationality is [vietnam, japan] without revealing data.\n");

    // 1. SETUP ACTORS
    const issuer = new Issuer();
    const holder = new Holder();
    const verifier = new Verifier();

    // 2. ISSUANCE (ISSUER -> HOLDER)
    console.log("--- PHASE 1: ISSUANCE ---");
    const credentialData = {
        id: "did:holder:123",
        name: "Alice Wonderland",
        age: 25, // > 18
        gender: "F",
        nationality: "vietnam"
    };
    console.log("Issuer issuing credential for:", credentialData);

    const vc = issuer.issueCredential(credentialData);
    console.log("\n[VC Structure]:");
    console.log(vc);

    // 3. PROOF DERIVATION (HOLDER)
    console.log("\n--- PHASE 2: PROOF DERIVATION ---");
    // Holder wants to prove:
    // 1. Possession of a valid IETF BBS signature.
    // 2. Disclose 'name' (Index 1).
    // 3. Prove Age (Index 2) >= 18 via Circuit.
    // 4. Prove Nationality (Index 4) is in ['vietnam', 'japan'] via Circuit.

    const discloseIndices = [1]; // Reveal Name
    const linkageConfigs: LinkageConfig[] = [
        { type: 'AGE_GTE', index: 2, minAge: 18 },
        { type: 'NATIONALITY_IN', index: 4, whitelist: ['vietnam', 'japan'] }
    ];

    console.log("Generating Proof with Config:", linkageConfigs);

    const proofBundle = await holder.deriveProof(
        vc,
        issuer.pk,
        discloseIndices,
        linkageConfigs
    );

    console.log("\n[VP Structure (Proof Bundle)]: (Summary)");
    console.log(proofBundle);

    // 4. VERIFICATION (VERIFIER)
    console.log("\n--- PHASE 3: VERIFICATION ---");
    // Verifier knows the disclosed message (Name) and the Policy (LinkageConfigs)
    const disclosedMessages = {
        1: hashToScalar(utf8ToBytes(String(credentialData.name)), DST.MAP_MSG)
    };

    const isValid = await verifier.verifyPresentation(
        proofBundle,
        issuer.pk,
        disclosedMessages,
        linkageConfigs
    );

    console.log("\n============================================================");
    if (isValid) {
        console.log("🎉  FINAL RESULT: SUCCESS - Credential Verified & All Predicates Satisfied!");
    } else {
        console.log("💀  FINAL RESULT: FAILED");
    }
    console.log("============================================================");
}

main().catch(console.error);
