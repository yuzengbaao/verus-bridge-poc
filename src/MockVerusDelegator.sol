// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract MockVerusDelegator {
    struct NotaryInfo {
        address main;
        address recovery;
        uint8 state;
    }

    address public owner;
    mapping(address => NotaryInfo) public notaryAddressMapping;
    mapping(bytes32 => bool) public processedTxids;
    mapping(bytes32 => bool) public saltsUsed;
    address[] public notaries;
    bytes32 public lastVerifiedExportTxid;
    uint256 public minSignatures = 1;

    event ImportSubmitted(bytes32 indexed txid, address indexed to, uint256 amount);
    event NotarizationSet(bytes32 indexed exportTxid);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor(
        address[] memory,
        address[] memory _notariesEthAddress,
        address[] memory,
        address[] memory
    ) {
        owner = msg.sender;
        for (uint i = 0; i < _notariesEthAddress.length; i++) {
            notaries.push(_notariesEthAddress[i]);
            notaryAddressMapping[_notariesEthAddress[i]] = NotaryInfo({
                main: _notariesEthAddress[i],
                recovery: address(0),
                state: 0
            });
        }
    }

    function setLatestData(
        bytes calldata serializedNotarization,
        bytes32 txid,
        uint32,
        bytes calldata data
    ) external {
        // Decode: (uint8[] vs, bytes32[] rs, bytes32[] ss, uint32[] heights, address[] notaryAddrs)
        uint8[] memory vs;
        bytes32[] memory rs;
        bytes32[] memory ss;
        uint32[] memory heights;
        address[] memory notaryAddresses;

        (vs, rs, ss, heights, notaryAddresses) = abi.decode(
            data, (uint8[], bytes32[], bytes32[], uint32[], address[])
        );

        require(notaryAddresses.length >= minSignatures, "Not enough sigs");

        for (uint i = 0; i < notaryAddresses.length; i++) {
            NotaryInfo memory info = notaryAddressMapping[notaryAddresses[i]];
            require(info.state == 0, "Notary not active");

            bytes32 messageHash = keccak256(serializedNotarization);
            address recovered = ecrecover(messageHash, vs[i], rs[i], ss[i]);
            require(recovered == notaryAddresses[i], "Sig mismatch");
        }

        lastVerifiedExportTxid = txid;
        emit NotarizationSet(txid);
    }

    function submitImports(bytes32 txid) external {
        require(!processedTxids[txid], "Already processed");
        processedTxids[txid] = true;
        emit ImportSubmitted(txid, msg.sender, 0);
    }

    function checkImport(bytes32 _imports) external view returns (bool) {
        return processedTxids[_imports];
    }
}
