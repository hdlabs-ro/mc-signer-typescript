# mc-signer
MariaChain Typescript Transaction Signer

# The demo's private key
The demo (`src/index.ts`, run by `npm start` and `npm run dev`) signs two transactions with the key in
`MC_SIGNER_PRIVATE_KEY`: a 32-byte secp256k1 private key in hex, `0x` optional.

    MC_SIGNER_PRIVATE_KEY=<your key in hex> npm start

Without it (unset or empty), the demo signs with a throwaway key made at random for that run, says so,
and never prints it. A malformed value stops the demo with a message naming the variable, never its
value. No private key is kept in this repository: never write one in its code or tests.

# Development mode (without build) - Execute example
npm run dev

# Build
npm run build

# Run
npm start

# Test
npm test

Builds, then runs the tests (`src/**/*.test.ts`) with Node's own test runner.
