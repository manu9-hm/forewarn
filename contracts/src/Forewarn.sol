// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IForewarn} from "./IForewarn.sol";

/// @title Forewarn
/// @notice A small neural network that reads another contract's bytecode and says whether it looks
///         like a phishing contract. It has no owner, no oracle and no upgrade path.
/// @dev The same integer steps exist in Python (ml/forewarn) and TypeScript (web/src/model.ts).
///
///      Inputs:  how often each pair of neighbouring opcodes occurs, hashed into 1024 buckets,
///               as floor(sqrt(2^24 * count / total)).
///      Network: 1024 inputs, 16 hidden units with ReLU, one output. Weights are 8-bit.
///      Model:   the 16,528 model bytes live in the code of a second contract, which is far
///               cheaper to read than storage.
contract Forewarn is IForewarn {
    uint256 private constant BUCKETS = 1024;
    uint256 private constant HIDDEN = 16;
    uint256 private constant WEIGHTS = BUCKETS * HIDDEN;
    uint256 private constant MODEL_SIZE = WEIGHTS + 8 * HIDDEN + 16;
    uint256 private constant MIN_CODE = 100;
    uint256 private constant MAX_HOPS = 3;

    /// @dev Selects every fourth byte of a word, leaving 24 zero bits above each for the sums.
    uint256 private constant LANES =
        0x000000FF000000FF000000FF000000FF000000FF000000FF000000FF000000FF;

    address private immutable MODEL;

    /// @notice Hash of the model bytes. Compare it with the model file in the repository.
    bytes32 public immutable modelHash;

    mapping(bytes32 codeHash => Report) private _known;

    event Scanned(address indexed target, address indexed judged, Verdict verdict, int64 score);

    error WrongModelSize();
    error DeployFailed();
    error NotJudgeable();

    constructor(bytes memory model) {
        if (model.length != MODEL_SIZE) revert WrongModelSize();
        modelHash = keccak256(model);
        // Init code that returns everything after itself. The leading 00 (STOP) in the stored code
        // means that nobody can execute the model as a program.
        bytes memory init = abi.encodePacked(
            hex"61",
            uint16(MODEL_SIZE + 1),
            hex"80600a3d393df3_00",
            model
        );
        address stored;
        assembly ("memory-safe") {
            stored := create(0, add(init, 32), mload(init))
        }
        if (stored == address(0) || stored.code.length != MODEL_SIZE + 1) revert DeployFailed();
        MODEL = stored;
    }

    /// @inheritdoc IForewarn
    function scan(address target) public view returns (Report memory report) {
        address judged = resolve(target);
        report = _known[judged.codehash];
        if (report.verdict == Verdict.Unscanned) report = _judge(judged.code);
        report.judged = judged;
    }

    /// @inheritdoc IForewarn
    function scanAndRemember(address target) external returns (Report memory report) {
        address judged = resolve(target);
        bytes32 codeHash = judged.codehash;
        report = _known[codeHash];
        if (report.verdict == Verdict.Unscanned) {
            report = _judge(judged.code);
            // An address without code can receive code later, so there is nothing to remember yet.
            if (report.verdict != Verdict.NoCode) _known[codeHash] = report;
            emit Scanned(target, judged, report.verdict, report.score);
        }
        report.judged = judged;
    }

    /// @inheritdoc IForewarn
    function scoreOf(bytes memory code) external view returns (int64 score, int64 threshold) {
        bool judgeable;
        (judgeable, score, threshold) = _run(code);
        if (!judgeable) revert NotJudgeable();
    }

    /// @notice Follow minimal proxies (EIP-1167) and delegated accounts (EIP-7702) to real code.
    /// @dev Upgradeable proxies keep their target in storage, which other contracts cannot read,
    ///      so those are judged by the proxy's own code.
    function resolve(address target) public view returns (address) {
        for (uint256 hop = 0; hop < MAX_HOPS; ++hop) {
            uint256 size = target.code.length;
            if (size != 45 && size != 23) break;
            bytes memory code = target.code;
            uint256 head;
            uint256 tail;
            assembly ("memory-safe") {
                head := mload(add(code, 32))
                tail := mload(add(code, 45)) // bytes 13 to 44 of a 45-byte stub
            }
            if (size == 45) {
                bool stub = bytes10(bytes32(head)) == hex"363d3d373d3d3d363d73" &&
                    uint120(tail) == 0x5af43d82803e903d91602b57fd5bf3;
                if (!stub) break;
                target = address(uint160(head >> 16));
            } else {
                if (bytes3(bytes32(head)) != hex"ef0100") break;
                target = address(uint160(head >> 72));
            }
        }
        return target;
    }

    function _judge(bytes memory code) private view returns (Report memory report) {
        if (code.length == 0) {
            report.verdict = Verdict.NoCode;
            return report;
        }
        (bool judgeable, int64 score, int64 threshold) = _run(code);
        if (!judgeable) {
            report.verdict = Verdict.TooShort;
            return report;
        }
        report.verdict = score > threshold ? Verdict.Suspicious : Verdict.Clear;
        report.score = score;
    }

    function _run(
        bytes memory code
    ) private view returns (bool judgeable, int64 score, int64 threshold) {
        if (code.length < MIN_CODE) return (false, 0, 0);
        (uint256[] memory counts, uint256 total) = _countPairs(code, _withoutMetadata(code));
        if (total == 0) return (false, 0, 0);
        (score, threshold) = _infer(counts, total);
        return (true, score, threshold);
    }

    /// @dev solc ends contracts with a CBOR block and its two-byte length. The block starts with
    ///      0xa_ and holds a hash of the source, which says nothing about behaviour.
    function _withoutMetadata(bytes memory code) private pure returns (uint256 length) {
        length = code.length;
        uint256 size = ((uint256(uint8(code[length - 2])) << 8) | uint8(code[length - 1])) + 2;
        if (size > 2 && size < length && uint8(code[length - size]) >> 4 == 0xa) length -= size;
    }

    /// @dev Walk the opcodes, jumping over the data that PUSH1..PUSH32 carry.
    function _countPairs(
        bytes memory code,
        uint256 length
    ) private pure returns (uint256[] memory counts, uint256 total) {
        counts = new uint256[](BUCKETS);
        assembly ("memory-safe") {
            let slots := add(counts, 32)
            let at := add(code, 32)
            let end := add(at, length)

            let previous := byte(0, mload(at))
            at := add(at, 1)
            if lt(sub(previous, 0x60), 32) { at := add(at, sub(previous, 0x5f)) }

            for {} lt(at, end) {} {
                let op := byte(0, mload(at))
                at := add(at, 1)
                if lt(sub(op, 0x60), 32) { at := add(at, sub(op, 0x5f)) }

                // Bucket = bits 16 to 25 of pair * 0x9E3779B1. Shifting by 11 instead of 16 and
                // masking with 1023 * 32 gives the byte offset of the slot directly.
                let slot := add(slots, and(shr(11, mul(or(shl(8, previous), op), 0x9E3779B1)), 0x7FE0))
                mstore(slot, add(mload(slot), 1))
                total := add(total, 1)
                previous := op
            }
        }
    }

    /// @dev A bucket's 16 weights are 16 bytes. They are spread over two words of eight 32-bit
    ///      lanes, so one MUL does eight multiplications. Weights are stored offset by 128 to stay
    ///      positive. Lanes cannot overflow: the squared inputs add up to at most 2^24, so 1024
    ///      inputs add up to at most 2^17, and 2^17 * 255 is below 2^32.
    function _infer(
        uint256[] memory counts,
        uint256 total
    ) private view returns (int64 score, int64 threshold) {
        address model = MODEL;
        bytes memory data = new bytes(MODEL_SIZE);
        uint256 evens; // hidden units 0 4 8 12 2 6 10 14, first unit in the top lane
        uint256 odds; // hidden units 1 5 9 13 3 7 11 15
        uint256 sum;
        assembly ("memory-safe") {
            let weights := add(data, 32)
            extcodecopy(model, weights, 1, mload(data)) // byte 0 is STOP
            let slots := add(counts, 32)

            for { let i := 0 } lt(i, BUCKETS) { i := add(i, 1) } {
                let count := mload(add(slots, shl(5, i)))
                if count {
                    // Integer square root by Newton's method. The start is never below the root,
                    // so x falls until it reaches the floor.
                    let square := div(shl(24, count), total)
                    let x := 4096
                    if lt(square, 0x10000) { x := 256 }
                    for {} square {} {
                        let next := shr(1, add(x, div(square, x)))
                        if iszero(lt(next, x)) { break }
                        x := next
                    }
                    x := mul(x, iszero(iszero(square)))

                    let row := shr(128, mload(add(weights, shl(4, i))))
                    row := or(row, shl(128, shr(16, row)))
                    evens := add(evens, mul(and(shr(8, row), LANES), x))
                    odds := add(odds, mul(and(row, LANES), x))
                    sum := add(sum, x)
                }
            }
        }
        return _output(data, evens, odds, sum);
    }

    /// @dev Second layer: score = offset + sum of out * max(0, hidden). The training code refuses to
    ///      export a model whose score could leave int64.
    function _output(
        bytes memory data,
        uint256 evens,
        uint256 odds,
        uint256 sum
    ) private pure returns (int64, int64) {
        uint256 tail = _word(data, WEIGHTS + 8 * HIDDEN);
        int256 score = int64(uint64(tail >> 192));
        int256 shift = int256(128 * sum); // undoes the +128 on every weight
        for (uint256 j = 0; j < HIDDEN; ++j) {
            uint256 lane = (j >> 2) + ((j & 2) << 1);
            uint256 packed = j & 1 == 0 ? evens : odds;
            int256 hidden = int256((packed >> (32 * (7 - lane))) & 0xFFFFFFFF) - shift;
            hidden += int32(uint32(_word(data, WEIGHTS + 4 * j) >> 224));
            if (hidden > 0) {
                int256 out = int32(uint32(_word(data, WEIGHTS + 4 * (HIDDEN + j)) >> 224));
                score += out * hidden;
            }
        }
        return (int64(score), int64(uint64(tail >> 128)));
    }

    function _word(bytes memory data, uint256 offset) private pure returns (uint256 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), offset))
        }
    }
}
