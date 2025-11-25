import { bls12_381 } from '@noble/curves/bls12-381.js';
import { expand_message_xmd } from '@noble/curves/abstract/hash-to-curve.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { DST } from '../consts.js';

// --- PRIMITIVES ---
const G1 = bls12_381.G1;
const G2 = bls12_381.G2;
const Fr = bls12_381.fields.Fr;

export { G1, G2, Fr };

// --- HELPERS ---
export function i2osp(value: number, length: number): Uint8Array {
    if (value < 0 || value >= 256 ** length) {
        throw new Error(`bad I2OSP call: value ${value} cannot fit in ${length} bytes`);
    }
    const bytes = new Uint8Array(length);
    for (let i = length - 1; i >= 0; i--) {
        bytes[i] = value & 0xff;
        value >>>= 8;
    }
    return bytes;
}

export function hashToScalar(msg: Uint8Array, dst: Uint8Array = DST.H2S): bigint {
    const hashed = expand_message_xmd(msg, dst, 48, sha256);
    return Fr.create(BigInt('0x' + bytesToHex(hashed)));
}

export function getH(index: number) {
    const seed = concatBytes(
        utf8ToBytes("MESSAGE_GENERATOR_SEED"),
        i2osp(index, 4)
    );
    return G1.hashToCurve(seed, { DST: DST.GENERATOR });
}

// --- CORE PROTOCOL ---

export function KeyGen() {
    const sk = Fr.fromBytes(bls12_381.utils.randomSecretKey());
    const pk = G2.Point.BASE.multiply(sk);
    return { sk, pk };
}

export function Sign(sk: bigint, messages: bigint[]) {
    let B = G1.Point.BASE;
    for (let i = 0; i < messages.length; i++) {
        B = B.add(getH(i).multiply(messages[i]));
    }

    let eData = concatBytes(Fr.toBytes(sk), B.toBytes(true));
    for (const m of messages) {
        eData = concatBytes(eData, Fr.toBytes(m));
    }
    const e = hashToScalar(eData, DST.E_GEN);

    const sk_plus_e = Fr.add(sk, e);
    const A = B.multiply(Fr.inv(sk_plus_e));

    return { A, e };
}

export function Verify(pk: typeof G2.Point.BASE, sig: { A: typeof G1.Point.BASE, e: bigint }, messages: bigint[]) {
    let B = G1.Point.BASE;
    for (let i = 0; i < messages.length; i++) {
        B = B.add(getH(i).multiply(messages[i]));
    }
    const W = pk.add(G2.Point.BASE.multiply(sig.e));
    const lh = bls12_381.pairing(sig.A, W);
    const rh = bls12_381.pairing(B, G2.Point.BASE);
    return bls12_381.fields.Fp12.eql(lh, rh);
}

// --- ZK PROOF GEN (MULTI-LINKAGE SUPPORT) ---
export function ProofGen(
    pk: typeof G2.Point.BASE,
    sig: { A: typeof G1.Point.BASE, e: bigint },
    messages: bigint[],
    disclosureIndices: number[],
    linkageIndices: number[] // Supported multiple linkages
) {
    // 1. Blinding
    const r1 = Fr.fromBytes(bls12_381.utils.randomSecretKey());
    const A_bar = sig.A.multiply(r1);

    // 2. ZK Randomness
    const hiddenIndices = messages.map((_, i) => i).filter(i => !disclosureIndices.includes(i));
    const randoms = {
        e: Fr.fromBytes(bls12_381.utils.randomSecretKey()),
        msgs: {} as { [key: number]: bigint }
    };
    hiddenIndices.forEach(idx => randoms.msgs[idx] = Fr.fromBytes(bls12_381.utils.randomSecretKey()));

    // 3. Linkage Setup (External Commitments)
    const C_exts: Record<number, typeof G1.Point.BASE> = {};
    const r_links: Record<number, bigint> = {};
    const random_r_links: Record<number, bigint> = {};
    const T_links: Record<number, typeof G1.Point.BASE> = {};

    const G_L = G1.Point.BASE;
    const H_L = G1.hashToCurve(DST.LINKAGE);

    for (const idx of linkageIndices) {
        if (!hiddenIndices.includes(idx)) {
            throw new Error(`Linkage index ${idx} must be a hidden message`);
        }

        const m_link = messages[idx];
        const random_m_link = randoms.msgs[idx]; // Reused randomness for equality proof

        const r = Fr.fromBytes(bls12_381.utils.randomSecretKey());
        r_links[idx] = r;

        const r_r = Fr.fromBytes(bls12_381.utils.randomSecretKey());
        random_r_links[idx] = r_r;

        // C_ext = m*G + r*H
        C_exts[idx] = G_L.multiply(m_link).add(H_L.multiply(r));

        // T_link = random_m*G + random_r*H
        T_links[idx] = G_L.multiply(random_m_link).add(H_L.multiply(r_r));
    }

    // 4. Commitments (BBS Part)
    let T_bbs = A_bar.multiply(randoms.e);
    hiddenIndices.forEach(idx => {
        T_bbs = T_bbs.add(getH(idx).multiply(randoms.msgs[idx]));
    });

    // 5. Challenge
    let publicData: Uint8Array = new Uint8Array(0);
    disclosureIndices.sort((a, b) => a - b).forEach(idx => {
        publicData = concatBytes(publicData, i2osp(idx, 4), Fr.toBytes(messages[idx]));
    });

    // Aggregate all C_exts and T_links into challenge
    let linkageData: Uint8Array = new Uint8Array(0);
    linkageIndices.sort((a, b) => a - b).forEach(idx => {
        linkageData = concatBytes(
            linkageData,
            C_exts[idx].toBytes(true),
            T_links[idx].toBytes(true)
        );
    });

    const challengeData = concatBytes(
        pk.toBytes(true),
        A_bar.toBytes(true),
        T_bbs.toBytes(true),
        linkageData, // Contains all T_links and C_exts
        publicData
    );
    const c = hashToScalar(challengeData);

    // 6. Responses
    const responses = {
        e: Fr.add(randoms.e, Fr.mul(c, sig.e)),
        r_links: {} as Record<number, bigint>,
        msgs: {} as { [key: number]: bigint }
    };

    // Calculate response for each linkage randomness
    for (const idx of linkageIndices) {
        // s_r = random_r + c * r
        responses.r_links[idx] = Fr.add(random_r_links[idx], Fr.mul(c, r_links[idx]));
    }

    hiddenIndices.forEach(idx => {
        responses.msgs[idx] = Fr.add(randoms.msgs[idx], Fr.mul(c, messages[idx]));
    });

    return {
        proof: {
            A_bar,
            T_bbs,
            C_exts, // Return map of commitments
            T_links, // Return map of T_links (for verification)
            challenge: c,
            responses,
            disclosureIndices,
            linkageIndices
        },
        witnesses: {
            r_links // Needed for Circuits
        }
    };
}

// --- ZK VERIFY (MULTI-LINKAGE SUPPORT) ---
export function VerifyProof(
    pk: typeof G2.Point.BASE,
    proof: ReturnType<typeof ProofGen>['proof'],
    disclosedMessages: { [key: number]: bigint }
) {
    const { A_bar, T_bbs, C_exts, T_links, challenge, responses, disclosureIndices, linkageIndices } = proof;
    const G_L = G1.Point.BASE;
    const H_L = G1.hashToCurve(DST.LINKAGE);

    // 1. Linkage Checks (for each linkage index)
    for (const idx of linkageIndices) {
        const s_m_link = responses.msgs[idx];
        const s_r_link = responses.r_links[idx];
        const C_ext = C_exts[idx];
        const T_link = T_links[idx];

        if (!s_m_link || !s_r_link || !C_ext || !T_link) return false;

        // T_link_rec = s_m * G + s_r * H - c * C_ext
        const T_link_rec = G_L.multiply(s_m_link)
            .add(H_L.multiply(s_r_link))
            .subtract(C_ext.multiply(challenge));

        if (!T_link_rec.equals(T_link)) return false;
    }

    // 2. Challenge Check
    let publicData: Uint8Array = new Uint8Array(0);
    const sortedDisclosed = [...disclosureIndices].sort((a, b) => a - b);
    for (const idx of sortedDisclosed) {
        const val = disclosedMessages[idx];
        if (val === undefined) return false;
        publicData = concatBytes(publicData, i2osp(idx, 4), Fr.toBytes(val));
    }

    let linkageData: Uint8Array = new Uint8Array(0);
    const sortedLinkages = [...linkageIndices].sort((a, b) => a - b);
    for (const idx of sortedLinkages) {
        linkageData = concatBytes(
            linkageData,
            C_exts[idx].toBytes(true),
            T_links[idx].toBytes(true)
        );
    }

    const challengeDataRec = concatBytes(
        pk.toBytes(true),
        A_bar.toBytes(true),
        T_bbs.toBytes(true),
        linkageData,
        publicData
    );

    return hashToScalar(challengeDataRec) === challenge;
}
