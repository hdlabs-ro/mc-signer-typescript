# mc-signer
MariaChain Typescript Transaction Signer

# The demo's private key
The demo (`src/index.ts`, run by `npm start` and `npm run dev`) signs two transactions with the key in
`MC_SIGNER_PRIVATE_KEY`: a 32-byte secp256k1 private key in hex, `0x` optional.

    MC_SIGNER_PRIVATE_KEY=<your key in hex> npm start

Without it (unset or empty), the demo signs with a throwaway key made at random for that run, says so,
and never prints it. A malformed value stops the demo with a message naming the variable, never its
value. No private key is kept in this repository: never write one in its code or tests.

# EIP-7702 authorizations
An account delegates its code to a contract by signing an authorization, as Ethereum's wallets do
(EIP-7702): a chain id (the network's, or `0n` for any chain), the address of the contract, and the
account's nonce when the chain applies it. A transaction carries a list of them, signed. Keys are hex
without `0x`, as `sign` takes them (`src/transaction/authorization.ts`, `src/transaction/mctx.ts`):

    import { signAuthorization } from "./transaction/authorization";
    import { MariaChainTransaction } from "./transaction/mctx";

    const authorization = signAuthorization({ chainId, address: delegateContract, nonce: accountNonce }, accountKey);
    const tx = new MariaChainTransaction(chainId, nonce, input, contractAddress, [authorization]);
    tx.sign(senderKey);
    const raw = tx.signedRawTransaction;

An authorization signed by the transaction's own sender takes the transaction's nonce plus one: the
chain counts the transaction's nonce first.

The transaction signs its list with its other fields, so that no authorization can be added or taken
once it is signed, and its raw form carries the list as a ninth element, after `s`. A transaction
without authorizations, or with an empty list, signs and encodes as before, with eight.

Refused, with an error that says why:
- a contract creation with authorizations;
- an authorization that isn't signed, or whose signature the chain would skip: a y parity other than
  0 or 1, an `s` above half the curve's order;
- an address that isn't 20 bytes; a nonce or a chain id below 0, or larger than the chain keeps them
  (64 bits for a nonce, 256 for a chain id).

## With the key elsewhere
For a key this code doesn't hold, such as a wallet's, each hash comes without one:
- `authorizationSigningHash({ chainId, address, nonce })` is the hash an authorization signs. Signed,
  it is a `SignedAuthorization`: `{ chainId, address, nonce, yParity, r, s }`.
- `tx.signingHash` is the hash a transaction signs. `tx.applySignature(signature)` takes its
  signature in the form `sign` returns, 65 bytes: r, s and the recovery id (0 or 1). Then
  `tx.signedRawTransaction` is its raw form.

# Development mode (without build) - Execute example
npm run dev

# Build
npm run build

# Run
npm start

# Test
npm test

Builds, then runs the tests (`src/**/*.test.ts`) with Node's own test runner.
