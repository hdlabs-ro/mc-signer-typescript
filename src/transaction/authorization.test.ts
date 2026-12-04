import { test } from "node:test";
import assert from "node:assert/strict";
import { Signature, computeAddress, hashAuthorization, toBeHex, verifyAuthorization } from "ethers";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { Authorization, SignedAuthorization, authorizationSigningHash, signAuthorization } from "./authorization";

// Tests make their own key each run: none is written in the repository.
function freshKeyHex(): string {
    return bytesToHex(secp256k1.utils.randomPrivateKey());
}

const DELEGATE = "0x000000000000000000000000000000000000aaaa";

function ethersSignature(authorization: SignedAuthorization): Signature {
    return Signature.from({ r: toBeHex(authorization.r, 32), s: toBeHex(authorization.s, 32), yParity: authorization.yParity });
}

test("an authorization signed with a throwaway key is one ethers' verifyAuthorization recovers to the key's address", () => {
    const key = freshKeyHex();
    // A network's chain id, and 0 for any chain.
    for (const chainId of [1980n, 0n]) {
        const authorization = { chainId, address: DELEGATE, nonce: 7n };
        const signed = signAuthorization(authorization, key);
        assert.deepEqual({ chainId: signed.chainId, address: signed.address, nonce: signed.nonce }, authorization);
        assert.equal(verifyAuthorization(authorization, ethersSignature(signed)), computeAddress(`0x${key}`));
    }
});

test("signing an authorization twice gives the same signature, with a low s", () => {
    const key = freshKeyHex();
    const authorization = { chainId: 18n, address: DELEGATE, nonce: 0n };
    const first = signAuthorization(authorization, key);
    assert.deepEqual(signAuthorization(authorization, key), first);
    assert.ok(first.yParity === 0 || first.yParity === 1);
    assert.ok(first.s <= secp256k1.CURVE.n / 2n, "s is high");
    assert.ok(Object.isFrozen(first));
});

test("the signed hash is the one ethers' hashAuthorization gives", () => {
    const authorizations: Authorization[] = [
        { chainId: 0n, address: DELEGATE, nonce: 0n },
        { chainId: 3637383940n, address: "0xc834a26003789aCCa7F68BBf89C2F5836ED8Bf5e", nonce: (1n << 64n) - 1n },
        { chainId: (1n << 256n) - 1n, address: DELEGATE, nonce: 1n },
    ];
    for (const authorization of authorizations) {
        assert.equal(authorizationSigningHash(authorization), hashAuthorization(authorization));
    }
});

test("refuses an address that isn't 20 bytes", () => {
    const key = freshKeyHex();
    for (const address of [DELEGATE.slice(0, -2), `${DELEGATE}00`, DELEGATE.slice(2), `0x${"zz".repeat(20)}`, ""]) {
        const authorization = { chainId: 1n, address, nonce: 0n };
        assert.throws(() => authorizationSigningHash(authorization), /authorization\.address must be 20 bytes/);
        assert.throws(() => signAuthorization(authorization, key), /authorization\.address must be 20 bytes/);
    }
});

test("refuses a nonce or chain id below 0, or larger than the chain keeps", () => {
    const key = freshKeyHex();
    const cases: Array<[Authorization, RegExp]> = [
        [{ chainId: -1n, address: DELEGATE, nonce: 0n }, /authorization\.chainId can't be below 0/],
        [{ chainId: 1n, address: DELEGATE, nonce: -1n }, /authorization\.nonce can't be below 0/],
        [{ chainId: 1n << 256n, address: DELEGATE, nonce: 0n }, /authorization\.chainId must fit in 256 bits/],
        [{ chainId: 1n, address: DELEGATE, nonce: 1n << 64n }, /authorization\.nonce must fit in 64 bits/],
    ];
    for (const [authorization, message] of cases) {
        assert.throws(() => authorizationSigningHash(authorization), message);
        assert.throws(() => signAuthorization(authorization, key), message);
    }
});
