pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";

/**
 * AgePredicateCircuit
 *
 * This is the actual ZK Circuit definition that corresponds to the
 * logic simulated in AgePredicate.ts.
 *
 * Proves:
 * 1. Poseidon(age, rand) == commitment  (binding with BBS linkage)
 * 2. age >= minAge                      (business predicate)
 */

template AgePredicate(bitLength) {
    // --- Public Inputs ---
    signal input commitment;     // Poseidon(age, rand)
    signal input minAge;         // Policy threshold (e.g. 18)

    // --- Private Inputs (Witnesses) ---
    signal input age;            // Actual age (field element)
    signal input rand;           // Randomness used in Poseidon commitment

    // --- 1. Poseidon Commitment Binding ---
    component pose = Poseidon(2);
    pose.inputs[0] <== age;
    pose.inputs[1] <== rand;
    pose.out === commitment;

    // Ensure age & minAge fit within bitLength bits
    component ageBits = Num2Bits(bitLength);
    ageBits.in <== age;
    component minBits = Num2Bits(bitLength);
    minBits.in <== minAge;

    // --- 2. Range Check (age >= minAge) ---
    component ge = GreaterEqThan(bitLength);
    ge.in[0] <== age;
    ge.in[1] <== minAge;
    ge.out === 1;
}

component main = AgePredicate(16);

