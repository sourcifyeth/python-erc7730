# Linter checks list
## ABI checks
The reference ABI is fetched from Sourcify for each deployment. In v2, the descriptor carries no ABI: its functions are the `display.formats` keys, and the display fields checks below validate them against the reference ABI. The "Extra function" and "Function mismatch" checks compare the ABI embedded in a v1 descriptor against the reference ABI, so they only apply to v1 descriptors.

The four "not verified" / "not supported" / "could not fetch" checks below are reported as errors instead when `--require-verified` is passed, so that a strict run never passes without having checked every deployment.

### Contract not verified
- **Level**: ⚠️ Warning 
- **Message**: `contract <address> on chain <chain_id> is not verified on Sourcify, descriptor ABIs will not be validated`
- **Description**: The contract is not verified on Sourcify, so there is no reference ABI. Subsequent checks are skipped for the current deployment.

### Proxy implementation not verified
- **Level**: ⚠️ Warning 
- **Message**: `contract <address> on chain <chain_id> is a proxy, and its implementation <address> is not verified on Sourcify, descriptor ABIs will not be validated`
- **Description**: Sourcify resolved the contract as a proxy, but one of its implementations is not verified, so the reference ABI would be incomplete. Subsequent checks are skipped for the current deployment.

### Chain not supported
- **Level**: ℹ️ Info 
- **Message**: `chain <chain_id> is not supported by Sourcify, descriptor ABIs will not be validated`
- **Description**: Sourcify does not support the chain of the deployment, so no reference ABI can be fetched. Subsequent checks are skipped for the current deployment.

### Could not fetch ABI
- **Level**: ⚠️ Warning 
- **Message**: `Fetching reference ABI for chain id <chain_id> failed, descriptor ABIs will not be validated: <error>`
- **Description**: ABI fetch from Sourcify has failed for another reason, such as a rate limit, a network error or a proxy resolution error. Subsequent checks are skipped for the current deployment.

### Deployment ABIs differ
- **Level**: ⚠️ Warning 
- **Message**: `The reference ABIs of the deployments do not all expose the same functions, display fields are validated against each distinct reference ABI: <chain id>:<address>, ...; <chain id>:<address>, ...`
- **Description**: The deployments of the descriptor do not have the same reference ABI. Display fields are validated once per distinct ABI, so findings may apply to some chains only (the contract URL in each finding tells which).

### Extra function
- **Level**: ⚠️ Warning 
- **Message**: `Function <function> (selector: <selector>) defined in descriptor ABIs does not exist in reference ABI (see <url>)`
- **Description**: A function found in the externally fetched ABI is not present in the ABI embedded in the v1 descriptor.

### Function mismatch
- **Level**: ⚠️ Warning 
- **Message**: `Function <function> (selector: <selector>) defined in descriptor ABIs does not match reference ABI (see <url>)`
- **Description**: A function found in the ABI embedded in the v1 descriptor does not match the one present in the externally fetched ABI.

## Deprecated fields checks
Both checks only apply to v2 descriptors. The ERC-7730 specification deprecates these fields, so the v2 linter rejects them.

### Deprecated ABI field
- **Level**: 🛑 Error 
- **Message**: ``The `context.contract.abi` field is deprecated and must not be set in v2 descriptors. Remove it: function signatures are declared by the `display.formats` keys, and ABIs are resolved from the verified contract.``
- **Description**: The descriptor sets the deprecated `context.contract.abi` field. Remove it.

### Deprecated schemas field
- **Level**: 🛑 Error 
- **Message**: ``The `context.eip712.schemas` field is deprecated and must not be set in v2 descriptors. Remove it: message types are declared by the `display.formats` keys, which must be EIP-712 `encodeType` strings.``
- **Description**: The descriptor sets the deprecated `context.eip712.schemas` field. Remove it.

## Format key checks
This check only applies to the contract `display.formats` keys of v2 descriptors that are function signatures, such as `withdraw(uint256 wad)`. A key that is a selector declares no type.

### Non-canonical type in format key
- **Level**: 🛑 Error 
- **Message**: ``Parameter "<name>" of display format key "<key>" has type "<type>". "<alias>" is an alias of "<canonical type>", and aliases are not permitted in format keys: use "<canonical type>". The function selector is computed from "<canonical type>", so a tool that hashes the key as written gets another selector.``
- **Message**: ``Parameter "<name>" of display format key "<key>" has type "<type>", and "<type>" is not a canonical Solidity type name. Use the type that the ABI of the function gives: uint8 to uint256, int8 to int256, bytes1 to bytes32, address, bool, bytes, string, function, fixed<M>x<N>, ufixed<M>x<N>, or "(…)" for a tuple. For instance, a contract is an address, an enum is a uint8 and a struct is a tuple.``
- **Description**: A parameter or a tuple component of the key has a type that is not a canonical type name of the Solidity ABI specification. The first message is for the aliases `uint`, `int`, `fixed`, `ufixed` and `byte`, also with array suffixes such as `uint[]`. The second message is for any other name, such as `uint7`, `bytes33` or the name of a contract, an enum or a struct. The ERC-7730 specification requires canonical type names in the keys, because the function selector is the hash of the signature with these names.

## Display fields checks

### Invalid EIP712 Schema
- **Level**: 🛑 Error 
- **Message**: `Primary type <type> is not present in schema types. Please make sure the EIP-712 schema includes a definition for the primary type.`
- **Description**: Computed primary type is not present in EIP-712 format. Sanity check that prevents subsequent checks to be run.

### Missing Display Format
- **Level**: 🛑 Error 
- **Message**: `Schema primary type <type> must have a display format defined.`
- **Description**: Primary type has no display format. Sanity check that prevents subsequent checks to be run.

### Invalid Display Field
- **Level**: 🛑 Error 
- **Message**: `A display field is defined for <path>, but it does not exist in <type/selector>. Please check the field path is valid according to the EIP-712 schema/ABI.`
- **Description**: Extra display format for unknown field

### Invalid Display Format
- **Level**: 🛑 Error 
- **Message**: `Type <type> is not in EIP712 schemas. Please check the type is valid according to the EIP-712 schema.`
- **Description**: Extra display format for unknown primary type

### Invalid Selector
- **Level**: 🛑 Error 
- **Message**: `Selector <selector> not found in ABI.`
- **Description**: Extra display format for unknown selector

### Optional Display field missing
- **Level**: ℹ️ Informational
 - **Message**: ``No display field is defined for path <path> in <type/selector>. If intentionally excluded, please add it to `excluded` list to avoid this warning.``
- **Description**: No display format defined for optional field.

### Missing display field
- **Level**: ⚠️ Warning 
 - **Message**: ``No display field is defined for path <path> in <type/selector>. If intentionally excluded, please add it to `excluded` list to avoid this warning.``
- **Description**: No display format for non-optional field.

## Map reference checks
These checks only apply to v2 descriptors. A map reference must reference a map defined in `$.metadata.maps`.

### Invalid map value
- **Level**: 🛑 Error 
- **Message**: `Value for key "<key>" in map <map> is invalid: <reason>`
- **Description**: A map value fails the checks of a constant value for the parameter that references the map. For instance, a `token` map value must be an address, and a `chainId` map value must be an integer.

### Missing map value
- **Level**: 🛑 Error 
- **Message**: `Map <map> is keyed by @.chainId, but it has no value for deployment chain <chain_id>. Add a value for this chain, or the descriptor is invalid on it.`
- **Description**: A map keyed by `@.chainId` has no value for a deployment chain. A wallet must consider the descriptor invalid on this chain.

## Max length checks

### Object too long
- **Level**: ⚠️ Warning 
 - **Message**: ``<object> `<value>` exceeds <size> characters and may be truncated on Ledger devices.``
- **Description**: Owner/Legal name/URL/Contract id/Display intent/Display id/Display label is too long.

## Type classifier checks
Linter tries to guess the type of the contract, and provides warning about missing fields that are usually present for the guessed type of contracts. For now only Permits contracts are identified using a simple heuristic

### Expected Display field missing
- **Level**: ⚠️ Warning 
 - **Message**: `Contract detected as Permit but no spender/amount/expiration field displayed`
