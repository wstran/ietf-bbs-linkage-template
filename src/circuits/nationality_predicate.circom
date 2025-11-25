pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";

/**
 * NationalityPredicateCircuit
 *
 * Proves that:
 * 1. Poseidon(nationalityCode, rand) == commitment.
 * 2. The nationality code is contained in a whitelist.
 * 3. Does NOT reveal which nationality it is.
 */

template NationalityPredicate(nWhitelist) {
    // --- Public Inputs ---
    signal input whitelist[nWhitelist]; // Allowed nationality codes
    signal input commitment;            // Poseidon(nationality, rand)

    // --- Private Inputs (Witnesses) ---
    signal input nationality;           // The secret nationality code
    signal input rand;                  // Randomness used in Poseidon commitment

    // --- 1. Poseidon Commitment Binding ---
    component pose = Poseidon(2);
    pose.inputs[0] <== nationality;
    pose.inputs[1] <== rand;
    pose.out === commitment;

    // Bound nationality to reasonable bit length (e.g., 16 bits)
    component natBits = Num2Bits(16);
    natBits.in <== nationality;

    // --- 2. Set Membership Check ---
    // Check if 'nationality' exists in 'whitelist'

    signal products[nWhitelist + 1];
    products[0] <== 1;
    for (var i = 0; i < nWhitelist; i++) {
        products[i+1] <== products[i] * (nationality - whitelist[i]);
    }
    products[nWhitelist] === 0;
}

component main = NationalityPredicate(5);

