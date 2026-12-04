import { test } from "node:test";
import assert from "node:assert/strict";
import { RlpStructuredData, Signature, concat, decodeRlp, getBytes, keccak256, recoverAddress, toBeHex, verifyAuthorization } from "ethers";
import { Authorization, SignedAuthorization, authorizationSigningHash } from "./authorization";
import { MariaChainTransaction } from "./mctx";

// The chain's own vectors, from hdlabs-ro/mariachain's core/types tests, which
// pin what the chain hashes, encodes and recovers. The chain made them with
// go-ethereum's test keys, which this repository never holds: their signatures
// are taken as given.

const TO = "0x3535353535353535353535353535353535353535";
const DELEGATE_A = "0x000000000000000000000000000000000000aaaa";
const DELEGATE_B = "0x000000000000000000000000000000000000bbbb";
// The accounts of the vectors' two keys.
const ACCOUNT_1 = "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b";
const ACCOUNT_2 = "0x71562b71999873db5b286df957af199ec94617f7";
const TRANSFER = "0xa9059cbb000000000000000000000000353535353535353535353535353535353535353500000000000000000000000000000000000000000000000000000000000003e8";

interface AuthorizationVector extends Authorization {
    sigHash: string;
    yParity: 0 | 1;
    r: string;
    s: string;
    authority: string;
}

interface TransactionVector {
    chainId: bigint;
    nonce: bigint;
    input: string;
    // The address called; none for a contract creation.
    to?: string;
    authorizations?: AuthorizationVector[];
    txRlp: string;
    sigHash: string;
    // The signed hash of the same fields without the list.
    sigHashNoList?: string;
    hash: string;
    sender: string;
}

// TestSetCodeAuthorizationVectors, in tx_setcode_test.go.
const AUTHORIZATION_VECTORS: AuthorizationVector[] = [
    {
        chainId: 1n, address: DELEGATE_A, nonce: 0n,
        sigHash: "0xf1bb37470b61c119a9ea15471d2b4e50b5f7503fdbdc27d4485ad2b4bd6decbe",
        yParity: 1,
        r: "0xa4005ee9bd9eace1f98bbac24843c3403116771fd9825b3f500515b57c812f7e",
        s: "0x689d0bd317175541e24d8e13695698c2587abbf3e804c8aff9b2d5cfa7454eb1",
        authority: ACCOUNT_2,
    },
    {
        chainId: 18n, address: DELEGATE_A, nonce: 5n,
        sigHash: "0x2612491a5c0766820095ccbd97df300cae72a24ae40e8b3e5b41001ec054f227",
        yParity: 0,
        r: "0x4a6dde43ee027b28df1cdbf32ecc57d550818360bce2c1b9d05691a9df4967f3",
        s: "0x6cebc2dd33be8edf69115f4a18c79222654fe7f759d08ddf7717316063c9cced",
        authority: ACCOUNT_1,
    },
    {
        chainId: 0n, address: DELEGATE_B, nonce: 4n,
        sigHash: "0x79ce3066adc63c5cadfc7c6b8ca4341e69e93b11b610e7eebdd2aa3d670f277c",
        yParity: 1,
        r: "0x219a0ff2567652a5130f09cd241069a1cde7d8010d3834047cd3f7512b41d4fa",
        s: "0x24653a92f81bf3f77bcb7f9e4cea0ed622feaf4352d1250fcd5e86fc0981e3a9",
        authority: ACCOUNT_2,
    },
    {
        chainId: 1980n, address: TO, nonce: 1n,
        sigHash: "0x40634469331711c1367d4e0438a5b9c4439248a92fd341d920a2caa0b2fd8bac",
        yParity: 1,
        r: "0xf91c76377e9bb9b825e06e87d8a71b6e1ef4cbad299b21312e2b34db011e227f",
        s: "0x2747f0e5b2aef7345c3ce5a47982f51bb8d1d9a044e55bde9a2a22827165155",
        authority: ACCOUNT_2,
    },
    {
        chainId: 1980n, address: DELEGATE_B, nonce: 3n,
        sigHash: "0x7b7562cae5a784ab0fe0cc4e52f9f0c26fd3da5e13aca362da8cc82a90cd829a",
        yParity: 1,
        r: "0x7c62b9796271c6eee5d7377c18d7b6b9879c5c4d87c4a5200363ef42d2cdcdc",
        s: "0x354d3c9b5decea85f5401f3267bbd4af4935827a7c1c88685750c720dd902989",
        authority: ACCOUNT_1,
    },
    {
        chainId: 1n, address: TO, nonce: 1n << 40n,
        sigHash: "0xb8037ea385c40ecce668541d8a90353bb58e9b4e27b6b7388ac050b4d57badce",
        yParity: 0,
        r: "0xcc5767e1cac8bacc28b73118dc76f6a3b4e5c83ed5cd9f30b4438853b3345e82",
        s: "0x6270c3432d7424209161849bc26bf27dbe6d66cf151f31812252f38450ea17fc",
        authority: ACCOUNT_1,
    },
];

// TestMcSignerVectors, in transaction_signing_test.go.
const TRANSACTION_VECTORS: TransactionVector[] = [
    {
        chainId: 1n, nonce: 0n, input: "0x", to: TO,
        txRlp: "0xf85c0180808094353535353535353535353535353535353535353526a0c3a18b7dbfcea7d67509db6743022599bdbe472b9f482e05c11d4b6af5e03269a013ad1a84d70e4297382248e41b454e566a5e45985d2605b4763f5045848c86c6",
        sigHash: "0x45894c05904986cdea3ac8e7022ab91ee07ef09cd6f850f8d643ec1d519b7ec5",
        hash: "0x7b87b92f024d8637d73e40b05bd0446188b11fa7b057e772de1cbfd3602f017a",
        sender: ACCOUNT_1,
    },
    {
        chainId: 1n, nonce: 1n, input: "0x01", to: TO,
        txRlp: "0xf85c0101018094353535353535353535353535353535353535353526a0722cdc5afd635b52d79dbaebc2c66e80aded8e3860b171101b9887fdb223b568a07d5094b09bc44d9993ad34cce7b0891bfaf79a3299355f64d2131cc131b97269",
        sigHash: "0xe6c1af579ea79ef036e53e520e3a77b364548d8d170a095e696b77ad174f5116",
        hash: "0x54cbbcce7899d91f4363cef49d06a67f7a34209de3c84db9b8f7d6cdebaf682e",
        sender: ACCOUNT_1,
    },
    {
        chainId: 1n, nonce: 2n, input: "0x6080604052",
        txRlp: "0xf86101028560806040520194000000000000000000000000000000000000000025a09df437a57f6102271ca1d0b7936e09bedc7228896171ebb41e671917f6e3e43aa0624df2e08c5def60f077d935af8e9c0aadac793bc48b330c35c4120392220d76",
        sigHash: "0x2f09aa4fb9a750c34c146e53c3bc541d279ef2ea3172ed3df5a387edf358db3b",
        hash: "0xa443ab17ad4842eb7cbd70818fdd4694f29406043268861926368bc74fa9e8a4",
        sender: ACCOUNT_2,
    },
    {
        chainId: 1n, nonce: 9n, input: TRANSFER, to: TO,
        txRlp: "0xf8a10109b844a9059cbb000000000000000000000000353535353535353535353535353535353535353500000000000000000000000000000000000000000000000000000000000003e88094353535353535353535353535353535353535353525a019421f9d352fd669cab4c4fd9bdf8128f09204f1ab62972bcf1721cbed9af137a05baf62c21d245f234fd678a7f471a55a2f72bc366702adc36aa65f82ec0d3376",
        sigHash: "0x53128cc5b8b13c8aeae0393cfe71810728420bea2ec742773b49679516b08f64",
        hash: "0xb9c9404d210d64a70f0b078db3cf642d699da9307507045d0cc5bb0d96b357c7",
        sender: ACCOUNT_2,
    },
    {
        chainId: 18n, nonce: 256n, input: "0x5544", to: TO,
        txRlp: "0xf860128201008255448094353535353535353535353535353535353535353547a07a24676c74b7e485da9f447f49ad8ae22769f1ced5f2303238eb03b894ed8682a075cf88650ad535e2146c4fe8e1c897ca8495633678d37709e4bd12b6dfc67935",
        sigHash: "0xfadfd51a75cbc7cb3e58418e2454d5f6ef15594e282b53a2c970b490fa5de088",
        hash: "0xed45c4b44439201a96912e51e7e115e200a102fafe2a404a1ca786b41e4e62dd",
        sender: ACCOUNT_1,
    },
    {
        chainId: 1980n, nonce: 7n, input: TRANSFER, to: TO,
        txRlp: "0xf8a58207bc07b844a9059cbb000000000000000000000000353535353535353535353535353535353535353500000000000000000000000000000000000000000000000000000000000003e880943535353535353535353535353535353535353535820f9ca0050cd135eae743861366dd68940e49ee6be2de8e4f739932e09c8a45bbb688b8a00301140182b128293f80b7f8f99b6b6edd7e6ad161fd310c52fbee0f6e324149",
        sigHash: "0xa913504707c02d7596a33ccc9c7a0cc7167fba0747ada2210273110644911c29",
        hash: "0xe89774e4d7cae6aa53b7fe1049b48264908db672c2ff3754fdec2606c9eae58c",
        sender: ACCOUNT_1,
    },
    {
        chainId: 1980n, nonce: 1n << 40n, input: "0x6080604052",
        txRlp: "0xf86b8207bc8601000000000085608060405201940000000000000000000000000000000000000000820f9ba092e7dc84a1b71750d47a748c063274c50ef864ca70c488744d926c87924f1153a0148f97c6ac497e0ca0e2304eb4e5788a198026b887f1047b1e9a2152dddfc8be",
        sigHash: "0x9ee177ccf757f03c8a0cf4df29181b3080bcea626a7feef3ea1e070095788dce",
        hash: "0x0919ed7ba7327ef7f0648ca9d791a049a61fbc52cf6da5a6b68709d644090168",
        sender: ACCOUNT_2,
    },
];

// TestMcSignerAuthListVectors, in transaction_signing_test.go: their
// authorizations are TestSetCodeAuthorizationVectors' first five.
const AUTHORIZATION_LIST_VECTORS: TransactionVector[] = [
    {
        chainId: 1n, nonce: 0n, input: TRANSFER, to: TO,
        authorizations: [AUTHORIZATION_VECTORS[0]],
        txRlp: "0xf8ff0180b844a9059cbb000000000000000000000000353535353535353535353535353535353535353500000000000000000000000000000000000000000000000000000000000003e88094353535353535353535353535353535353535353525a0fd7275bbc7873f4537628300de1a56f92a54b10e8aeb8c1f3759be29905ad031a06e46d1fba54625881f0206a28676ab2f7c05aaea5d518e537a3afd0d52647269f85cf85a0194000000000000000000000000000000000000aaaa8001a0a4005ee9bd9eace1f98bbac24843c3403116771fd9825b3f500515b57c812f7ea0689d0bd317175541e24d8e13695698c2587abbf3e804c8aff9b2d5cfa7454eb1",
        sigHash: "0x7ed8cd704285274e4cf6225a534be973bdff2d39d5e05aba70624a9baa78f930",
        sigHashNoList: "0x105446fcdbc85bceb86a26429f761c0eff2e4388450fc92c1983292f8aff6e76",
        hash: "0xad043d99914b77695d2d7393bb1f740783d01f3a1ea3766a6c5a39076fad1440",
        sender: ACCOUNT_1,
    },
    {
        // The sender's own authorization among them, for its nonce after the
        // transaction's, and for any chain.
        chainId: 18n, nonce: 3n, input: "0x5544", to: TO,
        authorizations: [AUTHORIZATION_VECTORS[1], AUTHORIZATION_VECTORS[2]],
        txRlp: "0xf9011812038255448094353535353535353535353535353535353535353547a013856b7e11e48b82318b524f161ba0189fabc8153bd60fa61fcb6ae840ab986da0357ef489993a385c83fc4f06b8e6730b4582dbb94974f60b1e7147aff3e8e5c7f8b8f85a1294000000000000000000000000000000000000aaaa0580a04a6dde43ee027b28df1cdbf32ecc57d550818360bce2c1b9d05691a9df4967f3a06cebc2dd33be8edf69115f4a18c79222654fe7f759d08ddf7717316063c9ccedf85a8094000000000000000000000000000000000000bbbb0401a0219a0ff2567652a5130f09cd241069a1cde7d8010d3834047cd3f7512b41d4faa024653a92f81bf3f77bcb7f9e4cea0ed622feaf4352d1250fcd5e86fc0981e3a9",
        sigHash: "0x4e00a190d235ad8780a40c77dfcac66b3b1010b1def7cc5509e57443990f7c8d",
        sigHashNoList: "0x1fe035cbbf7c6361b4c024a2861d6db52e04e3d52139e4c8709f51cea193d78a",
        hash: "0xd2155fc1b14471b67809fbaeccb59d14e119d5b7841215b0b8c47480bea60a7e",
        sender: ACCOUNT_2,
    },
    {
        // A call to the account that delegates.
        chainId: 1980n, nonce: 7n, input: TRANSFER, to: ACCOUNT_2,
        authorizations: [AUTHORIZATION_VECTORS[3]],
        txRlp: "0xf901058207bc07b844a9059cbb000000000000000000000000353535353535353535353535353535353535353500000000000000000000000000000000000000000000000000000000000003e8809471562b71999873db5b286df957af199ec94617f7820f9ba0a15f5a036f55ef235e9d978916f53ff371d961d9dbd43ffa2b393f5fdf50b47ca0486b9d9bdf024a743065f06587aecc58634916a3e8ea705d720e2c643882e6bff85ef85c8207bc9435353535353535353535353535353535353535350101a0f91c76377e9bb9b825e06e87d8a71b6e1ef4cbad299b21312e2b34db011e227fa002747f0e5b2aef7345c3ce5a47982f51bb8d1d9a044e55bde9a2a22827165155",
        sigHash: "0x94b2207448035405978cfbc2e680f72f6aa61858c0ee1da04ef8a761cf1852de",
        sigHashNoList: "0xe8ffbd0334fa204c7de61adc74a68da3440d15b01336345249b6ded6d706318b",
        hash: "0x8f4f818aa74c9dd8d635f1f0707bcf217297c01704ed259234f387d2e5d14edb",
        sender: ACCOUNT_1,
    },
    {
        chainId: 1980n, nonce: 2n, input: "0x", to: ACCOUNT_1,
        authorizations: [AUTHORIZATION_VECTORS[4], AUTHORIZATION_VECTORS[3]],
        txRlp: "0xf9011e8207bc02808094a94f5374fce5edbc8e2a8697c15331677e6ebf0b820f9ba0576cad894fcb46c61952b962b7641681e58f8c906829dc25ecd84171dd213969a067acd36d9f86daf567398b51facae68b7714333b22d8acdfd8feaeed1d9cbc3df8bcf85c8207bc94000000000000000000000000000000000000bbbb0301a007c62b9796271c6eee5d7377c18d7b6b9879c5c4d87c4a5200363ef42d2cdcdca0354d3c9b5decea85f5401f3267bbd4af4935827a7c1c88685750c720dd902989f85c8207bc9435353535353535353535353535353535353535350101a0f91c76377e9bb9b825e06e87d8a71b6e1ef4cbad299b21312e2b34db011e227fa002747f0e5b2aef7345c3ce5a47982f51bb8d1d9a044e55bde9a2a22827165155",
        sigHash: "0x14389994ed8eb65b4378a4ce46e8a85092500a0448b38ee38f8e3451f6b53bde",
        sigHashNoList: "0x30afe782ddd2aa618e92783b9119dc69b1fd92d41879eda902d1b8771be5290b",
        hash: "0x569f576dc4862ee1d56f17289bae92069b8b3446b4655285ac177384d1070fc7",
        sender: ACCOUNT_1,
    },
];

function signedAuthorization(vector: AuthorizationVector): SignedAuthorization {
    return { chainId: vector.chainId, address: vector.address, nonce: vector.nonce, yParity: vector.yParity, r: BigInt(vector.r), s: BigInt(vector.s) };
}

function transactionOf(vector: TransactionVector, authorizations: readonly SignedAuthorization[] = []): MariaChainTransaction {
    if (vector.to === undefined) {
        return new MariaChainTransaction(vector.chainId, vector.nonce, vector.input, true);
    }
    return new MariaChainTransaction(vector.chainId, vector.nonce, vector.input, vector.to, authorizations);
}

// The signature as sign returns it, r, s and the recovery id, from the v, r
// and s the vector's encoding holds, v being 35 + 2 * chainId + the recovery id.
function signatureOf(vector: TransactionVector): Uint8Array {
    const elements = decodeRlp(vector.txRlp) as RlpStructuredData[];
    const [v, r, s] = elements.slice(5, 8) as string[];
    const recoveryId = BigInt(v) - 35n - 2n * vector.chainId;
    assert.ok(recoveryId === 0n || recoveryId === 1n, `recovery id ${recoveryId}`);
    return getBytes(concat([toBeHex(r, 32), toBeHex(s, 32), toBeHex(recoveryId, 1)]));
}

test("each authorization's signed hash is the chain's, and its signature recovers, by ethers, to the chain's authority", () => {
    for (const [i, vector] of AUTHORIZATION_VECTORS.entries()) {
        const authorization = { chainId: vector.chainId, address: vector.address, nonce: vector.nonce };
        assert.equal(authorizationSigningHash(authorization), vector.sigHash, `vector ${i}`);
        const signature = Signature.from({ r: toBeHex(vector.r, 32), s: toBeHex(vector.s, 32), yParity: vector.yParity });
        assert.equal(verifyAuthorization(authorization, signature).toLowerCase(), vector.authority, `vector ${i}`);
    }
});

test("an authorization's signed hash is keccak256 of 0x05 and its RLP, written out byte by byte", () => {
    // TestSetCodeAuthorizationSigHash, in tx_setcode_test.go.
    const cases: Array<[Authorization, string]> = [
        [{ chainId: 1n, address: TO, nonce: 0n }, "0x05" + "d7" + "01" + "94" + TO.slice(2) + "80"],
        [{ chainId: 0n, address: TO, nonce: 1n << 40n }, "0x05" + "dd" + "80" + "94" + TO.slice(2) + "86010000000000"],
        [{ chainId: 1980n, address: DELEGATE_A, nonce: 0x7fn }, "0x05" + "d9" + "8207bc" + "94" + DELEGATE_A.slice(2) + "7f"],
    ];
    for (const [i, [authorization, preimage]] of cases.entries()) {
        assert.equal(authorizationSigningHash(authorization), keccak256(preimage), `case ${i}`);
    }
});

test("a transaction without authorizations: its signed hash, raw form and hash are the chain's, as before EIP-7702", () => {
    for (const [i, vector] of TRANSACTION_VECTORS.entries()) {
        const tx = transactionOf(vector);
        assert.equal(tx.signingHash, vector.sigHash, `vector ${i}`);
        tx.applySignature(signatureOf(vector));
        assert.equal(tx.signedRawTransaction, vector.txRlp, `vector ${i}`);
        assert.equal(keccak256(tx.signedRawTransaction), vector.hash, `vector ${i}`);
        assert.equal(recoverAddress(tx.signingHash, tx.signatureHex).toLowerCase(), vector.sender, `vector ${i}`);
    }
});

test("a transaction with authorizations: their signed hashes, and its signed hash, raw form and hash are the chain's", () => {
    for (const [i, vector] of AUTHORIZATION_LIST_VECTORS.entries()) {
        const vectorAuthorizations = vector.authorizations ?? [];
        for (const [j, authorization] of vectorAuthorizations.entries()) {
            assert.equal(authorizationSigningHash(authorization), authorization.sigHash, `vector ${i}, authorization ${j}`);
        }
        const tx = transactionOf(vector, vectorAuthorizations.map(signedAuthorization));
        assert.equal(tx.signingHash, vector.sigHash, `vector ${i}`);
        tx.applySignature(signatureOf(vector));
        assert.equal(tx.signedRawTransaction, vector.txRlp, `vector ${i}`);
        assert.equal(keccak256(tx.signedRawTransaction), vector.hash, `vector ${i}`);
        assert.equal(recoverAddress(tx.signingHash, tx.signatureHex).toLowerCase(), vector.sender, `vector ${i}`);
        // The list is signed: the same fields without it sign another hash.
        assert.equal(transactionOf(vector).signingHash, vector.sigHashNoList, `vector ${i}`);
    }
});
