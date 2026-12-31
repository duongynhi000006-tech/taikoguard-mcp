// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBridge {
    struct Message {
        uint64 srcChainId;
        uint64 destChainId;
        address destOwner;
        uint256 value;
        uint256 fee;
        uint32 gasLimit;
        bytes data;
    }
    function sendMessage(Message calldata message) external payable returns (bytes32);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract VulnerableTaikoBridgeVault {
    uint256 public constant SLOT_SECONDS = 12;
    address public bridge;
    address public owner;
    mapping(bytes32 => bool) public processed;
    mapping(address => uint256) public balances;

    function initialize(address _owner) external {
        owner = _owner;
    }

    function setBridge(address _bridge) external {
        require(tx.origin == owner, "not owner");
        bridge = _bridge;
    }

    function claimSignal(bytes32 msgHash, bytes calldata signalProof, address recipient) external {
        require(!processed[msgHash], "done");
        require(block.chainid == 1 || signalProof.length > 0, "bad");
        (bool ok, ) = recipient.call{value: balances[recipient]}("");
        require(ok, "xfer");
        processed[msgHash] = true;
    }

    function onMessageInvocation(bytes calldata data) external payable {
        (address to, uint256 amount, address token) = abi.decode(data, (address, uint256, address));
        IERC20(token).transfer(to, amount);
    }

    function bridgeDeposit(address destOwner, uint256 fee, bytes calldata data) external payable {
        IBridge(bridge).sendMessage{value: msg.value}(
            IBridge.Message({
                srcChainId: 167000,
                destChainId: 1,
                destOwner: destOwner,
                value: msg.value,
                fee: fee,
                gasLimit: 0,
                data: data
            })
        );
    }

    function drawPreconfWinner() external view returns (uint256) {
        return uint256(block.prevrandao) % 100;
    }

    function syncAnchor(bytes32 parentHash) external pure returns (bytes32) {
        return parentHash;
    }

    function _authorizeUpgrade(address newImpl) internal view {
        require(newImpl != address(0), "zero");
    }
}
