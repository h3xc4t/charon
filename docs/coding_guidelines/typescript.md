# TypeScript guidelines

Compile with TypeScript 7.1 for Node 24 and 26. The published types must also work with 5.9, the version most used. Types vanish at run time, and JavaScript callers never see them. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | Branded types, discriminated unions, `satisfies never` |
| Compile-time evaluation | Type-level only |
| Lint | typescript-eslint, strict with type information |
| Proof | None |
| Test | `node:test` |
| Debug assertion | None |
| Runtime error | `TypeError`, `RangeError`, an `Error` subclass |

typescript-eslint 8.77 supports TypeScript below 6.1 only. Install 6.0 for the linter beside 7.1 for the build, and type-check with both.

## 2. Project baseline

```json
{
  "compilerOptions": {
    "strict": true,
    "target": "es2024",
    "lib": ["es2024", "esnext.disposable"],
    "module": "nodenext",
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true,
    "noImplicitOverride": true,
    "noImplicitReturns": true,
    "noFallthroughCasesInSwitch": true,
    "noPropertyAccessFromIndexSignature": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "allowUnreachableCode": false,
    "allowUnusedLabels": false,
    "erasableSyntaxOnly": true,
    "verbatimModuleSyntax": true,
    "noEmit": true
  },
  "include": ["*.ts"]
}
```

```js
import tseslint from "typescript-eslint";

export default tseslint.config(tseslint.configs.strictTypeChecked, {
  languageOptions: { parserOptions: { projectService: true } },
  linterOptions: { reportUnusedDisableDirectives: "error" },
  rules: {
    "@typescript-eslint/consistent-type-assertions": ["error", { assertionStyle: "never" }],
    "@typescript-eslint/switch-exhaustiveness-check": "error",
    "@typescript-eslint/explicit-module-boundary-types": "error",
    "@typescript-eslint/strict-boolean-expressions": "error",
    "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    "max-depth": ["error", 4],
  },
});
```

Each disabled rule names itself and gives a reason after `--`.

## 3. Types and state

```ts
declare const unit: unique symbol;
type Unit<T, Name extends string> = T & { readonly [unit]: Name };

export type FileOffset = Unit<bigint, "FileOffset">;
export type ByteCount = Unit<number, "ByteCount">;

export type Outcome =
  | { readonly kind: "completed"; readonly transferred: ByteCount }
  | { readonly kind: "cancelled"; readonly partial: ByteCount }
  | { readonly kind: "failed"; readonly rawOsError: number };

const U64_MAX = 2n ** 64n - 1n;

export function fileOffset(bytes: bigint): FileOffset {
  if (bytes < 0n || bytes > U64_MAX) {
    throw new RangeError(`offset ${bytes} is outside the u64 range`);
  }
  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the only place that brands an offset
  return bytes as FileOffset;
}

export function byteCount(bytes: number): ByteCount {
  if (!Number.isInteger(bytes) || bytes < 0 || bytes > 0xffff_ffff) {
    throw new RangeError(`count ${bytes} is outside the u32 range`);
  }
  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the only place that brands a count
  return bytes as ByteCount;
}

export function transferred(outcome: Outcome): ByteCount {
  switch (outcome.kind) {
    case "completed":
      return outcome.transferred;
    case "cancelled":
      return outcome.partial;
    case "failed":
      return byteCount(0);
    default:
      return outcome satisfies never;
  }
}

export function readEnd(offset: FileOffset, length: ByteCount): FileOffset {
  return fileOffset(offset + BigInt(length));
}
```

- Types are compared by structure, so two aliases of `number` are the same. The brand keeps them apart.
- Create a branded value in one checked function only.
- End each `switch` over a union with `satisfies never`.
- Use `unknown` for foreign values. Never use `any`. Use unions of strings, not `enum`.
- The compiler does not follow open and closed states. Throw on use after close.

## 4. Compile-time evaluation

Derive types from one constant with `as const` and `keyof typeof`.

## 5. Failures

Reject with an `Error` subclass that has a `code` and the raw OS code. Pass on the origin as `cause`. Throw nothing but errors. Treat a caught value as `unknown`.

## 6. Control flow

Use `using` and `await using` for owners. Await every promise, or mark it with `void`: the linter checks this.

## 7. Arithmetic

`number` is exact only up to 2^53 − 1. Use `bigint` for offsets and other 64-bit values. Bit operators cut to 32 bits. Check with `Number.isSafeInteger`.

## 8. Allocation and ownership

A caller can change or detach an `ArrayBuffer` while an operation runs. Copy the input, or keep the memory with the engine. `FinalizationRegistry` may only report a leak.

## 9. Data layout and dispatch

Type tables as `Record<Kind, T>`, so that a missing key fails to compile.

## 10. Concurrency

Never block the event loop. An `AbortSignal` requests an engine cancel, and the promise settles after the terminal completion. Test a worker that ends with work in flight.

## 11. Wire formats

Use `DataView` and pass the byte order each time: its default is big-endian. Check the length first. Write a check for all JSON input.

## 12. Unsafe boundaries

Type assertions are banned outside the branding functions. Do not use the non-null `!`. Keep the native module behind one file.

## 13. Dependencies

Ship none at run time. Install with `--ignore-scripts` and a lock file.

## 14. Public APIs

Limit entry points with `exports`. Check the arguments of each public function at run time. Adding a member to a returned union breaks exhaustive callers.

## 15. Verification

Compile the published types with 5.9, 6.0 and 7.1. Keep misuse in a file of `// @ts-expect-error` lines, which fail when the error goes away.

## 16. Numerical contracts

Put the unit in the option name, such as `timeoutMs`.

## 17. Numerical libraries

None is needed.

## 18. Traits

Use interfaces for what callers supply. Mark fields `readonly`. Use `#private` fields, which also hold at run time.

## Older versions

`strict` is the default since 6.0. Set it anyway, for 5.9.
