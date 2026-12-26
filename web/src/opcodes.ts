const NAMES: Record<number, string> = {};
const list = (start: number, names: string) =>
  names.split(" ").forEach((name, i) => (NAMES[start + i] = name));

list(0x00, "STOP ADD MUL SUB DIV SDIV MOD SMOD ADDMOD MULMOD EXP SIGNEXTEND");
list(0x10, "LT GT SLT SGT EQ ISZERO AND OR XOR NOT BYTE SHL SHR SAR CLZ");
list(0x20, "KECCAK256");
list(0x30, "ADDRESS BALANCE ORIGIN CALLER CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY");
list(0x38, "CODESIZE CODECOPY GASPRICE EXTCODESIZE EXTCODECOPY RETURNDATASIZE RETURNDATACOPY");
list(0x3f, "EXTCODEHASH");
list(0x40, "BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT CHAINID SELFBALANCE");
list(0x48, "BASEFEE BLOBHASH BLOBBASEFEE");
list(0x50, "POP MLOAD MSTORE MSTORE8 SLOAD SSTORE JUMP JUMPI PC MSIZE GAS JUMPDEST TLOAD TSTORE");
list(0x5e, "MCOPY PUSH0");
list(0xf0, "CREATE CALL CALLCODE RETURN DELEGATECALL CREATE2");
list(0xfa, "STATICCALL");
list(0xfd, "REVERT INVALID SELFDESTRUCT");
for (let i = 0; i < 32; i++) NAMES[0x60 + i] = `PUSH${i + 1}`;
for (let i = 0; i < 16; i++) NAMES[0x80 + i] = `DUP${i + 1}`;
for (let i = 0; i < 16; i++) NAMES[0x90 + i] = `SWAP${i + 1}`;
for (let i = 0; i < 5; i++) NAMES[0xa0 + i] = `LOG${i}`;

export const opcodeName = (op: number) => NAMES[op] ?? `0x${op.toString(16).padStart(2, "0")}`;
