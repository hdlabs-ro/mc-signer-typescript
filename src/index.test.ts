import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { PRIVATE_KEY_VARIABLE } from "./demoKey";
import { MariaChainTransaction } from "./transaction/mctx";

// The demo is the package's entry point and runs on load, so it is run as `npm start` runs it.
function runDemo(key: string | undefined) {
    const env: NodeJS.ProcessEnv = { ...process.env };
    delete env[PRIVATE_KEY_VARIABLE];
    if (key !== undefined) {
        env[PRIVATE_KEY_VARIABLE] = key;
    }
    return spawnSync(process.execPath, [join(__dirname, "index.js")], { env, encoding: "utf8" });
}

function signatureLines(stdout: string): string[] {
    return stdout.split("\n").filter((line) => line.startsWith("Signature (hex):"));
}

test("without the variable, the demo says so and prints both signed transactions", () => {
    const result = runDemo(undefined);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, new RegExp(`${PRIVATE_KEY_VARIABLE} is not set: signing with a throwaway key`));
    assert.match(result.stdout, /Created TX:/);
    assert.match(result.stdout, /Created TX2:/);
    assert.equal(signatureLines(result.stdout).length, 2);
    assert.equal((result.stdout.match(/Signed raw transaction:/g) ?? []).length, 2);
});

test("without the variable, each run signs with a different key", () => {
    const first = signatureLines(runDemo(undefined).stdout);
    const second = signatureLines(runDemo(undefined).stdout);
    assert.notDeepEqual(first, second);
});

test("with the variable, the demo signs with its key and never prints it", () => {
    const key = bytesToHex(secp256k1.utils.randomPrivateKey());
    const result = runDemo(`0x${key}`);
    assert.equal(result.status, 0, result.stderr);
    // Signing is deterministic (RFC 6979): the same key gives the same signature.
    const expected = new MariaChainTransaction(BigInt(3637383940), BigInt(1980), "0x54455354", true).sign(key);
    assert.equal(signatureLines(result.stdout)[0], `Signature (hex): ${expected}`);
    assert.ok(!result.stdout.includes(key) && !result.stderr.includes(key), "the key was printed");
});

test("with a malformed variable, the demo stops, naming the variable and never its value", () => {
    const malformed = "0x" + "ab".repeat(31);
    const result = runDemo(malformed);
    assert.equal(result.status, 1);
    assert.match(result.stderr, new RegExp(PRIVATE_KEY_VARIABLE));
    assert.ok(!result.stdout.includes(malformed.slice(2)) && !result.stderr.includes(malformed.slice(2)), "the value was printed");
    assert.equal(signatureLines(result.stdout).length, 0);
});
