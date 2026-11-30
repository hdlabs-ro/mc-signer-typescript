import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";

export const PRIVATE_KEY_VARIABLE = "MC_SIGNER_PRIVATE_KEY";

export type DemoKeySource = "environment" | "throwaway";

export interface DemoKey {
    // Hex without 0x, as MariaChainTransaction.sign takes it.
    privateKeyHex: string;
    source: DemoKeySource;
}

const PRIVATE_KEY_HEX = /^(?:0x)?([0-9a-fA-F]{64})$/;

// The value is never part of the message: it may be a real key with a typo.
function malformedKeyError(): Error {
    return new Error(
        `${PRIVATE_KEY_VARIABLE} must be a 32-byte secp256k1 private key in hex (64 hex digits, 0x optional)`
    );
}

export function parsePrivateKey(value: string): string {
    const match = PRIVATE_KEY_HEX.exec(value.trim());
    if (match === null) {
        throw malformedKeyError();
    }
    const privateKeyHex = match[1].toLowerCase();
    // Zero and values at or above the curve order are 64 hex digits too, but no key.
    if (!secp256k1.utils.isValidPrivateKey(privateKeyHex)) {
        throw malformedKeyError();
    }
    return privateKeyHex;
}

export function generateThrowawayKey(): string {
    return bytesToHex(secp256k1.utils.randomPrivateKey());
}

export function resolveDemoKey(env: NodeJS.ProcessEnv = process.env): DemoKey {
    const value = env[PRIVATE_KEY_VARIABLE];
    if (value === undefined || value.trim() === "") {
        return { privateKeyHex: generateThrowawayKey(), source: "throwaway" };
    }
    return { privateKeyHex: parsePrivateKey(value), source: "environment" };
}
