import { BytesLike, RlpStructuredDataish, ZeroAddress, encodeRlp, getBytes, hexlify, keccak256 } from "ethers";
import { secp256k1 } from "@noble/curves/secp256k1";
import { SignedAuthorization, authorizationRlpFields, checkedAuthorizationList } from "./authorization";
import { bigIntToBytes, decodeSignature, signDigest } from "../utils/utils";

export class MariaChainTransaction {

    public readonly ChainId: bigint
    public readonly Nonce: bigint
    public readonly Input: string

    public IsContractCreation?: boolean
    public ContractAddress?: string

    // EIP-7702 authorizations, signed, in the order given; empty for none.
    public readonly AuthorizationList: readonly SignedAuthorization[]

    private SigBytes: Uint8Array<ArrayBuffer> = new Uint8Array(65);
    private V: bigint = BigInt(0)
    private R: bigint = BigInt(0)
    private S: bigint = BigInt(0)

    constructor(chainId: bigint, nonce: bigint, input: string)
    constructor(chainId: bigint, nonce: bigint, input: string, contractAddress: string, authorizationList?: readonly SignedAuthorization[])
    constructor(chainId: bigint, nonce: bigint, input: string, isContractCreation: boolean, authorizationList?: readonly SignedAuthorization[])
    constructor(chainId: bigint, nonce: bigint, input: string, isContractCreationOrAddress?: boolean | string, authorizationList: readonly SignedAuthorization[] = []) {
        this.ChainId = chainId
        this.Nonce = nonce
        this.Input = input
        if (typeof isContractCreationOrAddress === "boolean") {
            this.IsContractCreation = isContractCreationOrAddress
            this.ContractAddress = ""
        } else if (typeof isContractCreationOrAddress === "string") {
            this.IsContractCreation = false
            this.ContractAddress = isContractCreationOrAddress
        }
        this.AuthorizationList = checkedAuthorizationList(authorizationList)
        this.refuseCreationWithAuthorizations()
    }

    // The hash the sender signs, as the chain's McSigner.Hash makes it. The
    // authorization list is signed with the other fields, so that none can be
    // added to a signed transaction or taken from it.
    get signingHash(): string {
        return keccak256(encodeRlp([...this.transactionFields(), ...this.authorizationListField()]));
    }

    sign(privateKeyAsHex: string): string {
        this.applySignature(signDigest(this.signingHash, privateKeyAsHex));
        return hexlify(this.SigBytes);
    }

    // Takes a signature of signingHash made elsewhere, in the form sign returns:
    // r, s and the recovery id (0 or 1), 65 bytes. v is worked out from the
    // recovery id and the chain id, as sign does.
    applySignature(signature: BytesLike): void {
        const signatureBytes = getBytes(signature, "signature");
        if (signatureBytes.length !== 65) {
            throw new Error(`a signature is 65 bytes, r, s and the recovery id: got ${signatureBytes.length}`);
        }
        if (signatureBytes[64] > 1) {
            throw new Error(`a signature's recovery id, its last byte, must be 0 or 1: got ${signatureBytes[64]}`);
        }
        const { r, s, v } = decodeSignature(signatureBytes, this.ChainId);
        if (r <= 0n || r >= secp256k1.CURVE.n || s <= 0n || s >= secp256k1.CURVE.n) {
            throw new Error("a signature's r and s must each be above 0 and below the curve's order");
        }
        this.SigBytes.set(signatureBytes);
        this.V = v;
        this.R = r;
        this.S = s;
    }

    get signatureV(): bigint {
        return this.V;
    }
    get signatureR(): bigint {
        return this.R;
    }
    get signatureS(): bigint {
        return this.S;
    }

    get signatureHex(): string {
        return hexlify(this.SigBytes);
    }

    get signatureBytes(): Uint8Array<ArrayBuffer> {
        return this.SigBytes;
    }

    get signedRawTransaction(): string {
        if (this.V === BigInt(0) && this.V === BigInt(0) && this.V === BigInt(0)) {
            throw new Error("unsigned transaction can't be exported as raw data for chain submission");
        }
        return encodeRlp([
            ...this.transactionFields(),
            bigIntToBytes(this.V),
            bigIntToBytes(this.R),
            bigIntToBytes(this.S),
            ...this.authorizationListField(),
        ]);
    }

    // chainId, nonce, input, isContractCreation and contractAddress, as the
    // chain encodes them: the first five elements of what is signed and of the
    // raw form.
    private transactionFields(): RlpStructuredDataish[] {
        const isContractCreation4Encoding = this.IsContractCreation ? "0x01" : "0x";
        const contractAddress4Encoding = this.ContractAddress === undefined || this.ContractAddress == "" ? ZeroAddress : this.ContractAddress
        return [
            bigIntToBytes(this.ChainId),
            bigIntToBytes(this.Nonce),
            this.Input,
            isContractCreation4Encoding,
            contractAddress4Encoding,
        ];
    }

    // The list as one more element, last; none at all without authorizations,
    // so that such a transaction hashes and encodes as before EIP-7702. The
    // chain refuses an empty list, which would give a transaction two encodings.
    private authorizationListField(): RlpStructuredDataish[] {
        if (this.AuthorizationList.length === 0) {
            return [];
        }
        this.refuseCreationWithAuthorizations();
        return [this.AuthorizationList.map(authorizationRlpFields)];
    }

    // Checked again at each use, as IsContractCreation can be set after construction.
    private refuseCreationWithAuthorizations(): void {
        if (this.IsContractCreation && this.AuthorizationList.length > 0) {
            throw new Error("a contract creation can't carry authorizations: an authorization delegates an existing account, so the transaction must call an address");
        }
    }
}
