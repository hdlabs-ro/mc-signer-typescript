import { BigNumberish, RlpStructuredDataish, concat, encodeRlp, getBigInt, isHexString, keccak256 } from "ethers";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bigIntToBytes, decodeSignature, signDigest } from "../utils/utils";

// An EIP-7702 authorization, Ethereum's own: the account that signs it has its
// code delegated to the contract at `address`.
export interface Authorization {
    // The network's chain id, or 0 for an authorization any chain takes.
    readonly chainId: bigint;
    // The contract delegated to: 20 bytes, 0x and 40 hex digits.
    readonly address: string;
    // The signing account's nonce when the chain applies the authorization.
    readonly nonce: bigint;
}

// An authorization with its signature: the y parity (0 or 1), r and s.
export interface SignedAuthorization extends Authorization {
    readonly yParity: 0 | 1;
    readonly r: bigint;
    readonly s: bigint;
}

// EIP-7702's first byte of what an authorization signs, so that its signature
// can't pass for a transaction's.
const AUTHORIZATION_MAGIC = "0x05";

// The chain keeps an authorization's chain id in 256 bits and its nonce in 64:
// a larger one would make a transaction it can't decode.
const CHAIN_ID_BITS = 256;
const NONCE_BITS = 64;

const CURVE_ORDER = secp256k1.CURVE.n;
const HALF_CURVE_ORDER = CURVE_ORDER >> 1n;

// The hash an authorization's signature covers: keccak256(0x05 ‖ rlp([chainId, address, nonce])).
export function authorizationSigningHash(authorization: Authorization): string {
    const { chainId, address, nonce } = checkedFields(authorization, "authorization");
    return keccak256(concat([AUTHORIZATION_MAGIC, encodeRlp([bigIntToBytes(chainId), address, bigIntToBytes(nonce)])]));
}

// Signs an authorization with the authorizing account's key, hex without 0x as
// MariaChainTransaction.sign takes it. The signature is deterministic (RFC 6979)
// and has a low s, as EIP-7702 requires.
export function signAuthorization(authorization: Authorization, privateKeyAsHex: string): SignedAuthorization {
    const fields = checkedFields(authorization, "authorization");
    const signature = signDigest(authorizationSigningHash(fields), privateKeyAsHex);
    const { r, s } = decodeSignature(signature);
    return checkedSignedAuthorization({ ...fields, yParity: signature[64] as 0 | 1, r, s }, "authorization");
}

// Checks the authorizations a transaction takes, and copies them, frozen: the
// transaction's signature covers them, so they can't change once it has them.
export function checkedAuthorizationList(list: readonly SignedAuthorization[]): readonly SignedAuthorization[] {
    if (!Array.isArray(list)) {
        throw new Error("the authorization list must be an array of signed authorizations");
    }
    return Object.freeze(list.map((authorization, index) => checkedSignedAuthorization(authorization, `authorizationList[${index}]`)));
}

// An authorization as the chain encodes it in a transaction's list:
// rlp([chainId, address, nonce, yParity, r, s]), each number without leading zero bytes.
export function authorizationRlpFields(authorization: SignedAuthorization): RlpStructuredDataish {
    return [
        bigIntToBytes(authorization.chainId),
        authorization.address,
        bigIntToBytes(authorization.nonce),
        bigIntToBytes(authorization.yParity),
        bigIntToBytes(authorization.r),
        bigIntToBytes(authorization.s),
    ];
}

function checkedFields(authorization: Authorization, label: string): Authorization {
    if (typeof authorization !== "object" || authorization === null) {
        throw new Error(`${label} must be an object with a chainId, an address and a nonce`);
    }
    if (!isHexString(authorization.address, 20)) {
        throw new Error(`${label}.address must be 20 bytes: 0x and 40 hex digits`);
    }
    return {
        chainId: checkedUnsigned(authorization.chainId, `${label}.chainId`, CHAIN_ID_BITS),
        address: authorization.address,
        nonce: checkedUnsigned(authorization.nonce, `${label}.nonce`, NONCE_BITS),
    };
}

function notSignedError(label: string): Error {
    return new Error(`${label} is not signed: it needs its yParity, r and s, as signAuthorization gives them`);
}

function checkedSignedAuthorization(authorization: SignedAuthorization, label: string): SignedAuthorization {
    const fields = checkedFields(authorization, label);
    if (authorization.yParity == null || authorization.r == null || authorization.s == null) {
        throw notSignedError(label);
    }
    const yParity = getBigInt(authorization.yParity, `${label}.yParity`);
    const r = getBigInt(authorization.r, `${label}.r`);
    const s = getBigInt(authorization.s, `${label}.s`);
    // An all-zero signature is how an unsigned one is often left.
    if (r === 0n && s === 0n) {
        throw notSignedError(label);
    }
    if (yParity !== 0n && yParity !== 1n) {
        throw new Error(`${label}.yParity must be 0 or 1: got ${yParity}`);
    }
    if (r <= 0n || r >= CURVE_ORDER) {
        throw new Error(`${label}.r must be above 0 and below the curve's order`);
    }
    // The chain skips an authorization whose s is high, so it would delegate nothing.
    if (s <= 0n || s > HALF_CURVE_ORDER) {
        throw new Error(`${label}.s must be above 0 and at most half the curve's order: EIP-7702 takes a low s alone`);
    }
    return Object.freeze({ ...fields, yParity: yParity === 1n ? 1 : 0, r, s });
}

function checkedUnsigned(value: BigNumberish, name: string, bits: number): bigint {
    const number = getBigInt(value, name);
    if (number < 0n) {
        throw new Error(`${name} can't be below 0: got ${number}`);
    }
    if (number >> BigInt(bits) !== 0n) {
        throw new Error(`${name} must fit in ${bits} bits, as the chain keeps it: got ${number}`);
    }
    return number;
}
