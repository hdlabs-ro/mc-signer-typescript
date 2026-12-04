
import { getBigInt, getBytes, toBeArray } from "ethers";
import { hexToBytes } from "@noble/hashes/utils";
import { secp256k1 } from "@noble/curves/secp256k1";

// Signs a 32-byte digest, 0x and hex, with a key in hex without 0x: a low s, and
// deterministic (RFC 6979), so one key and one digest give one signature.
// Returns r, s and the recovery id, 65 bytes, as decodeSignature reads them.
export function signDigest(digest: string, privateKeyAsHex: string): Uint8Array<ArrayBuffer> {
    const signature = secp256k1.sign(getBytes(digest), hexToBytes(privateKeyAsHex), { lowS: true });
    const signatureBytes = new Uint8Array(65);
    signatureBytes.set(signature.toCompactRawBytes());
    signatureBytes[64] = signature.recovery;
    return signatureBytes;
}

export function bigIntToBytes(_value: bigint | number): Uint8Array {
    const value = getBigInt(_value, "value");
    const result = toBeArray(value);
    if (result.length > 32) {
        throw new Error("value too large to fit in 32 bytes");
    }
    return result;
}

export function decodeSignature(
    sig: Uint8Array,
    chainId: bigint = 0n
): { r: bigint; s: bigint; v: bigint } {
    if (sig.length !== 65) {
        throw new Error(`wrong size for signature: got ${sig.length}, want 65`);
    }
    const rBytes = sig.slice(0, 32);
    const sBytes = sig.slice(32, 64);
    const recovery = sig[64];
    const r = BigInt('0x' + Buffer.from(rBytes).toString('hex'));
    const s = BigInt('0x' + Buffer.from(sBytes).toString('hex'));
    let v: bigint;
    if (chainId !== 0n) {
        // v = recovery + 35 + chainId * 2
        v = BigInt(recovery) + 35n + chainId * 2n;
    } else {
        // v = recovery + 27
        v = BigInt(recovery) + 27n;
    }
    return { r, s, v };
}