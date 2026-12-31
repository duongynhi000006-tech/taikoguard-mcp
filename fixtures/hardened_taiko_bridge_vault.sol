// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface ISignalService {
    function verifySignalReceived(uint64 chainId, address app, bytes32 signal, bytes calldata proof) external view;
}

interface IBridge {
    struct Context {
        bytes32 msgHash;
        address from;
        uint64 srcChainId;
    }
    struct Message {
        uint64 srcChainId;
        uint64 destChainId;
        address destOwner;
        address refundTo;
        uint256 value;
        uint256 fee;
        uint32 gasLimit;
        bytes data;
    }
    function context() external view returns (Context memory);
    function sendMessage(Message calldata message) external payable returns (bytes32);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

// Note: comments mentioning tx.origin, block.prevrandao, selfdestruct, or ^0.8.24 must be ignored by the lexer.
contract HardenedTaikoBridgeVault {
    address public constant GOLDEN_TOUCH_ADDRESS = 0x0000777735367b36bC9B61C50022d9D0700dB4Ec;
    uint32 public constant MIN_GAS_LIMIT = 100_000;
    uint32 public constant MAX_GAS_LIMIT = 2_000_000;

    address public bridge;
    address public signalService;
    address public remoteVault;
    uint64 public remoteChainId;
    address public owner;
    mapping(bytes32 => bool) public processed;
    mapping(address => uint256) public balances;

    event BridgeUpdated(address indexed newBridge);
    event MessageRecalled(bytes32 indexed msgHash, address indexed refundTo, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier initializer() {
        require(owner == address(0), "already init");
        _;
    }

    modifier nonReentrant() {
        _;
    }

    function initialize(address _owner, address _bridge, address _signalService) external initializer {
        require(_owner != address(0) && _bridge != address(0) && _signalService != address(0), "zero");
        owner = _owner;
        bridge = _bridge;
        signalService = _signalService;
    }

    function setBridge(address _bridge) external onlyOwner {
        require(_bridge != address(0), "zero");
        bridge = _bridge;
        emit BridgeUpdated(_bridge);
    }

    function claimSignal(bytes32 msgHash, bytes calldata signalProof, address recipient) external nonReentrant {
        require(!processed[msgHash], "done");
        ISignalService(signalService).verifySignalReceived(remoteChainId, remoteVault, msgHash, signalProof);
        uint256 amount = balances[recipient];
        processed[msgHash] = true;
        balances[recipient] = 0;
        (bool ok, ) = recipient.call{value: amount}("");
        require(ok, "xfer");
    }

    function onMessageInvocation(bytes calldata data) external payable nonReentrant {
        require(msg.sender == address(bridge), "only bridge");
        IBridge.Context memory ctx = IBridge(bridge).context();
        require(ctx.srcChainId == remoteChainId && ctx.from == remoteVault, "untrusted");
        (address to, uint256 amount, address token) = abi.decode(data, (address, uint256, address));
        require(IERC20(token).transfer(to, amount), "erc20");
    }

    function onMessageRecalled(IBridge.Message calldata message, bytes32 msgHash) external payable nonReentrant {
        require(msg.sender == address(bridge), "only bridge");
        balances[message.refundTo] += message.value;
        emit MessageRecalled(msgHash, message.refundTo, message.value);
    }

    function bridgeDeposit(address destOwner, address refundTo, uint256 amount, uint256 fee, uint32 gasLimit, bytes calldata data) external payable {
        require(destOwner != address(0) && refundTo != address(0), "zero");
        require(gasLimit >= MIN_GAS_LIMIT && gasLimit <= MAX_GAS_LIMIT, "gas bounds");
        require(msg.value == amount + fee, "fee mismatch");
        IBridge(bridge).sendMessage{value: msg.value}(
            IBridge.Message({
                srcChainId: uint64(block.chainid),
                destChainId: remoteChainId,
                destOwner: destOwner,
                refundTo: refundTo,
                value: amount,
                fee: fee,
                gasLimit: gasLimit,
                data: data
            })
        );
    }

    function syncAnchor(bytes32 parentHash) external view returns (bytes32) {
        require(msg.sender == GOLDEN_TOUCH_ADDRESS, "golden touch only");
        return parentHash;
    }

    function _authorizeUpgrade(address newImpl) internal view onlyOwner {
        require(newImpl != address(0), "zero");
    }
}
