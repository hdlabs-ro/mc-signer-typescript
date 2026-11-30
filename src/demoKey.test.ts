import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { PRIVATE_KEY_VARIABLE, parsePrivateKey, resolveDemoKey } from "./demoKey";

// Tests make their own key each run: none is written in the repository.
function freshKeyHex(): string {
    return bytesToHex(secp256k1.utils.randomPrivateKey());
}

test("takes the key from the variable", () => {
    const key = freshKeyHex();
    const demoKey = resolveDemoKey({ [PRIVATE_KEY_VARIABLE]: key });
    assert.deepEqual(demoKey, { privateKeyHex: key, source: "environment" });
});

test("accepts the key with 0x, in upper case, around spaces", () => {
    const key = freshKeyHex();
    const demoKey = resolveDemoKey({ [PRIVATE_KEY_VARIABLE]: ` 0x${key.toUpperCase()}\n` });
    assert.deepEqual(demoKey, { privateKeyHex: key, source: "environment" });
});

test("makes a throwaway key when the variable is unset or empty", () => {
    for (const env of [{}, { [PRIVATE_KEY_VARIABLE]: "" }, { [PRIVATE_KEY_VARIABLE]: "  " }]) {
        const demoKey = resolveDemoKey(env);
        assert.equal(demoKey.source, "throwaway");
        assert.ok(secp256k1.utils.isValidPrivateKey(demoKey.privateKeyHex));
    }
});

test("makes a different throwaway key each time", () => {
    const first = resolveDemoKey({}).privateKeyHex;
    const second = resolveDemoKey({}).privateKeyHex;
    assert.notEqual(first, second);
});

test("refuses a malformed key, naming the variable and never its value", () => {
    const tooShort = freshKeyHex().slice(2);
    const notHex = "zz" + freshKeyHex().slice(2);
    const zero = "0".repeat(64);
    const curveOrder = secp256k1.CURVE.n.toString(16);
    for (const value of [tooShort, notHex, zero, curveOrder, "0x12", "not a key"]) {
        assert.throws(
            () => parsePrivateKey(value),
            (error: Error) => {
                assert.match(error.message, new RegExp(PRIVATE_KEY_VARIABLE));
                assert.ok(!error.message.includes(value), "the message holds the value");
                return true;
            }
        );
    }
});
