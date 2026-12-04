import { test } from "node:test";
import assert from "node:assert/strict";
import {
    RlpStructuredData, Signature, SigningKey, computeAddress, concat, decodeRlp, encodeRlp, getBytes, keccak256,
    recoverAddress, toBeHex, verifyAuthorization,
} from "ethers";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { SignedAuthorization, signAuthorization } from "./authorization";
import { MariaChainTransaction } from "./mctx";

// Tests make their own key each run: none is written in the repository.
function freshKeyHex(): string {
    return bytesToHex(secp256k1.utils.randomPrivateKey());
}

const CHAIN_ID = 1980n;
const INPUT = "0x5544";
const CALLED = "0x3535353535353535353535353535353535353535";
const DELEGATE_A = "0x000000000000000000000000000000000000aaaa";
const DELEGATE_B = "0x000000000000000000000000000000000000bbbb";

function decodedElements(raw: string): RlpStructuredData[] {
    const decoded = decodeRlp(raw);
    assert.ok(Array.isArray(decoded), "the raw form is an RLP list");
    return decoded;
}

// A number as decodeRlp gives it back: big-endian, no leading zero byte, 0 empty.
function rlpNumber(value: bigint | number): string {
    return BigInt(value) === 0n ? "0x" : toBeHex(value);
}

function someAuthorization(nonce: bigint = 0n): SignedAuthorization {
    return signAuthorization({ chainId: CHAIN_ID, address: DELEGATE_A, nonce }, freshKeyHex());
}

test("a transaction with two authorizations has nine elements, the two last, in order, and its signature recovers to the sender's key", () => {
    const senderKey = freshKeyHex();
    const sender = computeAddress(`0x${senderKey}`);
    const otherKey = freshKeyHex();
    const nonce = 41n;
    const authorizations = [
        signAuthorization({ chainId: CHAIN_ID, address: DELEGATE_A, nonce: 3n }, otherKey),
        // The sender's own: the chain counts the transaction's nonce first.
        signAuthorization({ chainId: 0n, address: DELEGATE_B, nonce: nonce + 1n }, senderKey),
    ];
    const tx = new MariaChainTransaction(CHAIN_ID, nonce, INPUT, sender, authorizations);
    tx.sign(senderKey);

    const elements = decodedElements(tx.signedRawTransaction);
    assert.equal(elements.length, 9);
    assert.deepEqual(elements[8], authorizations.map((authorization) => [
        rlpNumber(authorization.chainId), authorization.address, rlpNumber(authorization.nonce),
        rlpNumber(authorization.yParity), rlpNumber(authorization.r), rlpNumber(authorization.s),
    ]));
    const authorities = authorizations.map((authorization) => verifyAuthorization(authorization,
        Signature.from({ r: toBeHex(authorization.r, 32), s: toBeHex(authorization.s, 32), yParity: authorization.yParity })));
    assert.deepEqual(authorities, [computeAddress(`0x${otherKey}`), sender]);

    // The signed hash, made again from the decoded fields and list.
    const signedHash = keccak256(encodeRlp([...elements.slice(0, 5), elements[8]]));
    assert.equal(signedHash, tx.signingHash);
    const [v, r, s] = elements.slice(5, 8) as string[];
    const yParity = BigInt(v) - 35n - 2n * CHAIN_ID === 1n ? 1 : 0;
    assert.equal(recoverAddress(signedHash, Signature.from({ r: toBeHex(r, 32), s: toBeHex(s, 32), yParity })), sender);
});

test("the list's numbers have no leading zero byte, as the chain encodes them", () => {
    const authorization: SignedAuthorization = {
        chainId: 0n, address: DELEGATE_A, nonce: 0n, yParity: 0, r: (1n << 247n) + 1n, s: (1n << 240n) + 1n,
    };
    const tx = new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, [authorization]);
    tx.sign(freshKeyHex());
    const [encoded] = decodedElements(tx.signedRawTransaction)[8] as string[][];
    assert.deepEqual(encoded.map((element) => getBytes(element).length), [0, 20, 0, 0, 31, 31]);
});

test("refuses a contract creation with authorizations, made so at construction or after", () => {
    const authorization = someAuthorization();
    const refused = /a contract creation can't carry authorizations/;
    assert.throws(() => new MariaChainTransaction(CHAIN_ID, 0n, INPUT, true, [authorization]), refused);

    const tx = new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, [authorization]);
    const key = freshKeyHex();
    tx.sign(key);
    tx.IsContractCreation = true;
    assert.throws(() => tx.signingHash, refused);
    assert.throws(() => tx.sign(key), refused);
    assert.throws(() => tx.signedRawTransaction, refused);
});

test("refuses an authorization that isn't signed", () => {
    const signed = someAuthorization();
    // As a caller without types might hand them over.
    const unsigned = { chainId: CHAIN_ID, address: DELEGATE_A, nonce: 0n } as SignedAuthorization;
    const zeroSignature: SignedAuthorization = { ...signed, yParity: 0, r: 0n, s: 0n };
    assert.throws(() => new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, [unsigned]), /authorizationList\[0\] is not signed/);
    assert.throws(() => new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, [signed, zeroSignature]), /authorizationList\[1\] is not signed/);
});

test("refuses an authorization whose signature the chain would skip", () => {
    const signed = someAuthorization();
    const n = secp256k1.CURVE.n;
    // The same signature with s mirrored, n - s: valid ECDSA, but a high s.
    const highS: SignedAuthorization = { ...signed, s: n - signed.s, yParity: signed.yParity === 1 ? 0 : 1 };
    const cases: Array<[SignedAuthorization, RegExp]> = [
        [{ ...signed, yParity: 2 as 0 | 1 }, /authorizationList\[0\]\.yParity must be 0 or 1/],
        [highS, /authorizationList\[0\]\.s must be above 0 and at most half the curve's order/],
        [{ ...signed, r: n }, /authorizationList\[0\]\.r must be above 0 and below the curve's order/],
        [{ ...signed, address: DELEGATE_A.slice(0, -2) }, /authorizationList\[0\]\.address must be 20 bytes/],
        [{ ...signed, nonce: -1n }, /authorizationList\[0\]\.nonce can't be below 0/],
    ];
    for (const [authorization, message] of cases) {
        assert.throws(() => new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, [authorization]), message);
    }
});

test("an empty list gives the bytes of no list", () => {
    const key = freshKeyHex();
    const withEmptyList = new MariaChainTransaction(CHAIN_ID, 5n, INPUT, CALLED, []);
    const withoutList = new MariaChainTransaction(CHAIN_ID, 5n, INPUT, CALLED);
    assert.equal(withEmptyList.signingHash, withoutList.signingHash);
    assert.equal(withEmptyList.sign(key), withoutList.sign(key));
    assert.equal(withEmptyList.signedRawTransaction, withoutList.signedRawTransaction);
    assert.equal(decodedElements(withEmptyList.signedRawTransaction).length, 8);
});

test("the list is the transaction's own copy, which can't change", () => {
    const authorizations = [someAuthorization()];
    const tx = new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED, authorizations);
    authorizations.push(someAuthorization(1n));
    assert.equal(tx.AuthorizationList.length, 1);
    assert.ok(Object.isFrozen(tx.AuthorizationList) && Object.isFrozen(tx.AuthorizationList[0]));
});

test("a signature of signingHash made elsewhere gives the raw form sign gives", () => {
    const key = freshKeyHex();
    const authorizations = [someAuthorization()];
    const signedHere = new MariaChainTransaction(CHAIN_ID, 9n, INPUT, CALLED, authorizations);
    signedHere.sign(key);

    // ethers' SigningKey stands for a wallet that signs the hash and hands back r, s and the y parity.
    const signedElsewhere = new MariaChainTransaction(CHAIN_ID, 9n, INPUT, CALLED, authorizations);
    const signature = new SigningKey(`0x${key}`).sign(signedElsewhere.signingHash);
    signedElsewhere.applySignature(concat([signature.r, signature.s, toBeHex(signature.yParity, 1)]));
    assert.equal(signedElsewhere.signedRawTransaction, signedHere.signedRawTransaction);
    assert.equal(signedElsewhere.signatureV, signedHere.signatureV);
});

test("refuses a signature that isn't 65 bytes, has a recovery id other than 0 or 1, or an r or s out of range", () => {
    const tx = new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED);
    const signature = getBytes(new MariaChainTransaction(CHAIN_ID, 0n, INPUT, CALLED).sign(freshKeyHex()));
    const withV27 = Uint8Array.from(signature);
    withV27[64] = 27;
    assert.throws(() => tx.applySignature(signature.slice(0, 64)), /a signature is 65 bytes, r, s and the recovery id: got 64/);
    assert.throws(() => tx.applySignature(withV27), /recovery id, its last byte, must be 0 or 1: got 27/);
    assert.throws(() => tx.applySignature(new Uint8Array(65)), /r and s must each be above 0 and below the curve's order/);
    assert.throws(() => tx.signedRawTransaction, /unsigned transaction/);
});
