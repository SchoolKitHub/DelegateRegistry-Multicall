// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.21;

/**
 * @title IDelegateRegistry Interface
 * @notice Interface for the DelegateRegistry contract at 0x00000000000000447e69651d841bd8d104bed493
 * 
 * VULNERABILITY NOTICE:
 * This interface exposes the multicall function which performs unchecked delegatecalls
 * using user-provided calldata. The function is external, payable, and has NO:
 * - msg.sender validations
 * - Access control modifiers (onlyOwner, etc.)
 * - Rate limiting
 * 
 * This was detected by Glider query:
 * Instructions().delegate_calls().filter(has_global_df and missing_msg_sender_validations)
 * 
 * @dev The contract uses hash-based storage for delegations. Key storage locations:
 * - delegations[hash] where hash = keccak256(abi.encodePacked(from, rights, to, ...))
 * - Delegations are self-managed (from == msg.sender always)
 */
interface IDelegateRegistry {
    
    /// @notice Delegation types supported by the registry
    enum DelegationType {
        NONE,       // No delegation
        ALL,        // Full delegation for all assets
        CONTRACT,   // Delegation for specific contract
        ERC721,     // Delegation for specific ERC721 token
        ERC20,      // Delegation for ERC20 tokens
        ERC1155     // Delegation for ERC1155 tokens
    }
    
    /// @notice Struct representing a delegation
    struct Delegation {
        DelegationType type_;
        address to;
        address from;
        bytes32 rights;
        address contract_;
        uint256 tokenId;
        uint256 amount;
    }
    
    // ============ EVENTS ============
    
    event DelegateAll(address indexed from, address indexed to, bytes32 rights, bool enable);
    event DelegateContract(address indexed from, address indexed to, address indexed contract_, bytes32 rights, bool enable);
    event DelegateERC721(address indexed from, address indexed to, address indexed contract_, uint256 tokenId, bytes32 rights, bool enable);
    event DelegateERC20(address indexed from, address indexed to, address indexed contract_, bytes32 rights, uint256 amount);
    event DelegateERC1155(address indexed from, address indexed to, address indexed contract_, uint256 tokenId, bytes32 rights, uint256 amount);
    
    // ============ VULNERABLE FUNCTION ============
    
    /**
     * @notice VULNERABLE: Performs batch delegatecalls with user-provided data
     * @dev This function loops over data[] and delegatecalls each to address(this)
     *      WITHOUT any authentication or access control checks.
     * 
     * EXPLOIT VECTOR:
     * - Anyone can call this with arbitrary calldata
     * - All public functions can be called in batch
     * - No rate limiting or reentrancy guards
     * 
     * @param data Array of encoded function calls to execute
     * @return results Array of return data from each call
     */
    function multicall(bytes[] calldata data) external payable returns (bytes[] memory results);
    
    // ============ DELEGATION FUNCTIONS ============
    
    /**
     * @notice Delegate all rights to another address
     * @param to Address to delegate to
     * @param rights Specific rights identifier (bytes32(0) for all rights)
     * @param enable True to enable, false to revoke
     * @return delegationHash The hash of this delegation
     */
    function delegateAll(address to, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash);
    
    /**
     * @notice Delegate rights for a specific contract
     */
    function delegateContract(address to, address contract_, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash);
    
    /**
     * @notice Delegate a specific ERC721 token
     */
    function delegateERC721(address to, address contract_, uint256 tokenId, bytes32 rights, bool enable) external payable returns (bytes32 delegationHash);
    
    /**
     * @notice Delegate ERC20 tokens with specific amount
     */
    function delegateERC20(address to, address contract_, bytes32 rights, uint256 amount) external payable returns (bytes32 delegationHash);
    
    /**
     * @notice Delegate ERC1155 tokens
     */
    function delegateERC1155(address to, address contract_, uint256 tokenId, bytes32 rights, uint256 amount) external payable returns (bytes32 delegationHash);
    
    // ============ CHECK FUNCTIONS ============
    
    /**
     * @notice Check if an address has full delegation from another
     * @param to The delegated address
     * @param from The delegating address
     * @param rights Specific rights to check
     * @return valid True if delegation exists
     */
    function checkDelegateForAll(address to, address from, bytes32 rights) external view returns (bool valid);
    
    /**
     * @notice Check delegation for a specific contract
     */
    function checkDelegateForContract(address to, address from, address contract_, bytes32 rights) external view returns (bool valid);
    
    /**
     * @notice Check delegation for a specific ERC721 token
     */
    function checkDelegateForERC721(address to, address from, address contract_, uint256 tokenId, bytes32 rights) external view returns (bool valid);
    
    /**
     * @notice Check delegation for ERC20 tokens
     */
    function checkDelegateForERC20(address to, address from, address contract_, bytes32 rights) external view returns (uint256 amount);
    
    /**
     * @notice Check delegation for ERC1155 tokens
     */
    function checkDelegateForERC1155(address to, address from, address contract_, uint256 tokenId, bytes32 rights) external view returns (uint256 amount);
    
    // ============ ENUMERATION FUNCTIONS ============
    
    /**
     * @notice Get all incoming delegations for an address
     */
    function getIncomingDelegations(address to) external view returns (Delegation[] memory delegations);
    
    /**
     * @notice Get all outgoing delegations from an address
     */
    function getOutgoingDelegations(address from) external view returns (Delegation[] memory delegations);
    
    /**
     * @notice Get incoming delegation hashes
     */
    function getIncomingDelegationHashes(address to) external view returns (bytes32[] memory delegationHashes);
    
    /**
     * @notice Get outgoing delegation hashes
     */
    function getOutgoingDelegationHashes(address from) external view returns (bytes32[] memory delegationHashes);
    
    /**
     * @notice Get delegation details by hash
     */
    function getDelegationsFromHashes(bytes32[] calldata delegationHashes) external view returns (Delegation[] memory delegations);
    
    // ============ UTILITY FUNCTIONS ============
    
    /**
     * @notice Check ERC165 interface support
     */
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
    
    /**
     * @notice Sweep any ETH accidentally sent to the contract
     */
    function sweep() external;
}
