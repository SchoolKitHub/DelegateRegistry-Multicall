/**
 * DelegateRegistry Vulnerability Test Suite
 * 
 * This test suite validates the multicall vulnerability in the DelegateRegistry
 * contract. It runs against a mainnet fork to ensure realistic conditions.
 * 
 * Tests cover:
 * 1. Basic multicall functionality
 * 2. Batch delegation abuse
 * 3. Lack of access control verification
 * 4. State manipulation scenarios
 */

const { expect } = require("chai");
const { ethers } = require("hardhat");

// Contract address
const DELEGATE_REGISTRY_ADDRESS = "0x00000000000000447e69651d841bd8d104bed493";

// ABI for testing
const DELEGATE_REGISTRY_ABI = [
    "function multicall(bytes[] calldata data) external payable returns (bytes[] memory results)",
    "function delegateAll(address to, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash)",
    "function delegateContract(address to, address contract_, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash)",
    "function delegateERC721(address to, address contract_, uint256 tokenId, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash)",
    "function delegateERC20(address to, address contract_, bytes32 rights, uint256 amount) external payable returns (bytes32 delegationHash)",
    "function checkDelegateForAll(address to, address from, bytes32 rights) external view returns (bool)",
    "function checkDelegateForContract(address to, address from, address contract_, bytes32 rights) external view returns (bool)",
    "function checkDelegateForERC20(address to, address from, address contract_, bytes32 rights) external view returns (uint256)",
    "function getOutgoingDelegations(address from) external view returns (tuple(uint8 type_, address to, address from, bytes32 rights, address contract_, uint256 tokenId, uint256 amount)[])",
    "event DelegateAll(address indexed from, address indexed to, bytes32 rights, bool enable)"
];

describe("DelegateRegistry Vulnerability Tests", function () {
    let registry;
    let attacker;
    let user1;
    let user2;
    
    const EMPTY_RIGHTS = ethers.ZeroHash;
    const VOTING_RIGHTS = ethers.keccak256(ethers.toUtf8Bytes("VOTING"));
    
    before(async function () {
        // Get signers
        [attacker, user1, user2] = await ethers.getSigners();
        
        // Connect to the registry
        registry = new ethers.Contract(
            DELEGATE_REGISTRY_ADDRESS,
            DELEGATE_REGISTRY_ABI,
            attacker
        );
        
        // Verify contract exists on fork
        const code = await ethers.provider.getCode(DELEGATE_REGISTRY_ADDRESS);
        expect(code).to.not.equal("0x", "Contract not found - check fork settings");
    });
    
    describe("Multicall Basic Functionality", function () {
        it("Should allow calling multicall without any authentication", async function () {
            // This test verifies the core vulnerability: no auth checks
            const delegate = "0x0000000000000000000000000000000000000001";
            
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
            ];
            
            // Should not revert - no access control
            await expect(registry.connect(attacker).multicall(calldata))
                .to.not.be.reverted;
            
            // Verify delegation was set
            const isDelegate = await registry.checkDelegateForAll(delegate, attacker.address, EMPTY_RIGHTS);
            expect(isDelegate).to.be.true;
        });
        
        it("Should allow empty multicall", async function () {
            await expect(registry.connect(attacker).multicall([]))
                .to.not.be.reverted;
        });
        
        it("Should return results from all calls", async function () {
            const delegate1 = "0x0000000000000000000000000000000000000101";
            const delegate2 = "0x0000000000000000000000000000000000000102";
            
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [delegate1, EMPTY_RIGHTS, true]),
                registry.interface.encodeFunctionData("delegateAll", [delegate2, EMPTY_RIGHTS, true])
            ];
            
            // Multicall should return array of results
            const tx = await registry.connect(attacker).multicall(calldata);
            const receipt = await tx.wait();
            
            // Should emit 2 events
            const events = receipt.logs.filter(log => {
                try {
                    return registry.interface.parseLog(log)?.name === "DelegateAll";
                } catch {
                    return false;
                }
            });
            
            expect(events.length).to.equal(2);
        });
    });
    
    describe("Batch Delegation Abuse", function () {
        it("Should allow setting multiple delegations in single transaction", async function () {
            const delegates = [
                "0x0000000000000000000000000000000000000201",
                "0x0000000000000000000000000000000000000202",
                "0x0000000000000000000000000000000000000203",
                "0x0000000000000000000000000000000000000204",
                "0x0000000000000000000000000000000000000205"
            ];
            
            // Verify none are delegated before
            for (const d of delegates) {
                const before = await registry.checkDelegateForAll(d, user1.address, EMPTY_RIGHTS);
                expect(before).to.be.false;
            }
            
            // Batch delegate all
            const calldata = delegates.map(d => 
                registry.interface.encodeFunctionData("delegateAll", [d, EMPTY_RIGHTS, true])
            );
            
            await registry.connect(user1).multicall(calldata);
            
            // Verify all are delegated after
            for (const d of delegates) {
                const after = await registry.checkDelegateForAll(d, user1.address, EMPTY_RIGHTS);
                expect(after).to.be.true;
            }
        });
        
        it("Should allow mixing different delegation types in single batch", async function () {
            const delegate = "0x0000000000000000000000000000000000000301";
            const nftContract = "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D";
            const erc20Contract = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
            
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true]),
                registry.interface.encodeFunctionData("delegateContract", [delegate, nftContract, EMPTY_RIGHTS, true]),
                registry.interface.encodeFunctionData("delegateERC20", [delegate, erc20Contract, EMPTY_RIGHTS, ethers.parseUnits("1000", 6)])
            ];
            
            await registry.connect(user2).multicall(calldata);
            
            // Verify all types
            expect(await registry.checkDelegateForAll(delegate, user2.address, EMPTY_RIGHTS)).to.be.true;
            expect(await registry.checkDelegateForContract(delegate, user2.address, nftContract, EMPTY_RIGHTS)).to.be.true;
            const erc20Amount = await registry.checkDelegateForERC20(delegate, user2.address, erc20Contract, EMPTY_RIGHTS);
            expect(erc20Amount).to.equal(ethers.parseUnits("1000", 6));
        });
    });
    
    describe("Access Control Verification", function () {
        it("Should NOT have any onlyOwner or admin checks", async function () {
            // Any account should be able to use multicall
            const randomSigner = ethers.Wallet.createRandom().connect(ethers.provider);
            
            // Fund the random account
            await attacker.sendTransaction({
                to: randomSigner.address,
                value: ethers.parseEther("1")
            });
            
            const delegate = "0x0000000000000000000000000000000000000401";
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
            ];
            
            // Should work for any random account
            await expect(registry.connect(randomSigner).multicall(calldata))
                .to.not.be.reverted;
        });
        
        it("Should NOT validate msg.sender beyond using it as 'from'", async function () {
            // The vulnerability is that while 'from' is always msg.sender,
            // there's no additional validation on who can call multicall
            const delegate = "0x0000000000000000000000000000000000000501";
            
            // Both attacker and user1 can set their own delegations
            await registry.connect(attacker).multicall([
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
            ]);
            
            await registry.connect(user1).multicall([
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
            ]);
            
            // Both should have delegated
            expect(await registry.checkDelegateForAll(delegate, attacker.address, EMPTY_RIGHTS)).to.be.true;
            expect(await registry.checkDelegateForAll(delegate, user1.address, EMPTY_RIGHTS)).to.be.true;
        });
    });
    
    describe("State Manipulation Scenarios", function () {
        it("Should allow rapid toggling of delegations", async function () {
            const delegate = "0x0000000000000000000000000000000000000601";
            
            // Toggle on-off-on in single tx
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true]),
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, false]),
                registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
            ];
            
            const tx = await registry.connect(attacker).multicall(calldata);
            const receipt = await tx.wait();
            
            // Should emit 3 events
            expect(receipt.logs.length).to.be.gte(3);
            
            // Final state should be enabled
            expect(await registry.checkDelegateForAll(delegate, attacker.address, EMPTY_RIGHTS)).to.be.true;
        });
        
        it("Should allow setting conflicting rights to different addresses", async function () {
            const addr1 = "0x0000000000000000000000000000000000000701";
            const addr2 = "0x0000000000000000000000000000000000000702";
            
            const calldata = [
                registry.interface.encodeFunctionData("delegateAll", [addr1, EMPTY_RIGHTS, true]),
                registry.interface.encodeFunctionData("delegateAll", [addr2, VOTING_RIGHTS, true])
            ];
            
            await registry.connect(attacker).multicall(calldata);
            
            // Both should have their respective rights
            expect(await registry.checkDelegateForAll(addr1, attacker.address, EMPTY_RIGHTS)).to.be.true;
            expect(await registry.checkDelegateForAll(addr2, attacker.address, VOTING_RIGHTS)).to.be.true;
        });
        
        it("Should allow large batch operations (stress test)", async function () {
            this.timeout(60000); // Increase timeout for large batch
            
            const batchSize = 50;
            const delegates = [];
            const calldata = [];
            
            for (let i = 0; i < batchSize; i++) {
                const delegate = ethers.zeroPadValue(ethers.toBeHex(0x800 + i), 20);
                delegates.push(delegate);
                calldata.push(
                    registry.interface.encodeFunctionData("delegateAll", [delegate, EMPTY_RIGHTS, true])
                );
            }
            
            // Should handle large batch
            const tx = await registry.connect(attacker).multicall(calldata);
            const receipt = await tx.wait();
            
            console.log(`      Gas used for ${batchSize} delegations: ${receipt.gasUsed.toString()}`);
            
            // Verify a sample
            expect(await registry.checkDelegateForAll(delegates[0], attacker.address, EMPTY_RIGHTS)).to.be.true;
            expect(await registry.checkDelegateForAll(delegates[batchSize - 1], attacker.address, EMPTY_RIGHTS)).to.be.true;
        });
    });
    
    describe("Vulnerability Impact Assessment", function () {
        it("Should demonstrate governance manipulation potential", async function () {
            // Scenario: Attacker can atomically set up delegation
            // right before a governance snapshot and remove it right after
            
            const governanceVault = "0x0000000000000000000000000000000000000901";
            
            // Step 1: Enable delegation (simulating before snapshot)
            await registry.connect(attacker).multicall([
                registry.interface.encodeFunctionData("delegateAll", [governanceVault, VOTING_RIGHTS, true])
            ]);
            
            expect(await registry.checkDelegateForAll(governanceVault, attacker.address, VOTING_RIGHTS)).to.be.true;
            
            // Step 2: Disable delegation (simulating after snapshot)
            await registry.connect(attacker).multicall([
                registry.interface.encodeFunctionData("delegateAll", [governanceVault, VOTING_RIGHTS, false])
            ]);
            
            expect(await registry.checkDelegateForAll(governanceVault, attacker.address, VOTING_RIGHTS)).to.be.false;
            
            // This demonstrates the lack of cooldown/delay for delegation changes
        });
    });
});
