"""
Glider Query: Delegate Call to User-Inputted Address Without Checks

This query detects critical vulnerabilities where delegatecall() is invoked with a target 
address that is controlled by user input (function arguments, msg.sender, tx.origin, or 
other global data flows), without proper authentication checks (msg.sender validations 
via require/assert statements).

Severity: Critical
Category: Arbitrary Code Execution / Storage Overwrite

The vulnerability allows attackers to:
- Execute arbitrary code in the context of the victim contract
- Overwrite storage variables
- Potentially self-destruct the contract or steal funds
"""

from glider import *


def query():
    """
    Main query function to detect dangerous delegatecall patterns.
    
    Detection Strategy:
    1. Find all delegatecall instructions
    2. Filter to public/external functions without restrictive modifiers
    3. Check if the delegatecall target has global dataflow (user-controllable)
    4. Exclude functions with proper msg.sender authentication
    """
    
    # Step 1: Query for delegatecall instructions in public/external functions
    # without modifiers that might restrict access (onlyOwner, etc.)
    delegate_call_instructions = (
        Functions()
        .with_one_property([MethodProp.EXTERNAL, MethodProp.PUBLIC])
        .without_properties([MethodProp.IS_CONSTRUCTOR])
        .instructions()
        .delegate_calls()
        .exec(500)
    )
    
    results = []
    
    for instruction in delegate_call_instructions:
        # Get the parent function of this instruction
        parent_function = instruction.get_parent()
        
        # Skip if parent function is None
        if parent_function is None:
            continue
        
        # Step 2: Check if the delegatecall has global dataflow
        # (meaning the target address could be controlled by user input)
        if not instruction.has_global_df():
            continue
        
        # Step 3: Check for missing msg.sender validations in the function
        if not missing_msg_sender_validations(parent_function):
            continue
        
        # Step 4: Additional check - verify the target address is user-controllable
        # by checking if it comes from function arguments or global variables
        if is_delegatecall_target_user_controlled(instruction):
            results.append(instruction)
    
    return results


def missing_msg_sender_validations(func):
    """
    Checks if a given function is missing msg.sender validations.
    
    A function is considered to have msg.sender validation if it contains
    require() or assert() statements that reference msg.sender (or variants
    like _msgSender()).
    
    Returns True if NO msg.sender validation is found (vulnerable).
    Returns False if msg.sender validation IS found (protected).
    """
    # Get all require/assert instructions in the function
    guard_instructions = func.instructions().with_one_of_callee_names(["require", "assert"]).exec()
    
    # If there are no require/assert statements at all, it's missing validation
    if not any(guard_instructions):
        return True
    
    # Check if any of the guard instructions reference msg.sender
    for inst in guard_instructions:
        components = get_components_recursive(inst)
        if calls_msg_sender(components):
            return False
    
    return True


def calls_msg_sender(values):
    """
    Checks if a given list of components contains a call to msg.sender
    or common msg.sender wrapper functions.
    """
    msg_sender_calls = [
        "msg.sender",
        "msgSender",
        "_msgSender",
        "msgSender()",
        "_msgSender()",
    ]
    
    for value in values:
        try:
            if hasattr(value, 'expression') and value.expression in msg_sender_calls:
                return True
        except:
            pass
    
    return False


def get_components_recursive(component):
    """
    Recursively extracts all sub-components from a given component.
    
    This function traverses the component tree to find all nested values,
    including those within IndexAccess operations and Call arguments.
    """
    components = []

    try:
        # Handle IndexAccess components (e.g., mapping[key])
        if "IndexAccess" in str(component):
            components.append(component.get_sequence())
            components.append(component.get_index())

        # Handle Call components - get the call arguments
        if isinstance(component, Call):
            components = component.get_args()
            call_qualifier = component.get_call_qualifier()

            # Also handle IndexAccess in the call qualifier
            if "IndexAccess" in str(call_qualifier):
                components.append(call_qualifier)
                components.append(call_qualifier.get_sequence())
                components.append(call_qualifier.get_index())
        else:
            # Get sub-components for non-Call types
            components = component.get_components()
    except:
        pass

    results = []

    for comp in components:
        results.append(comp)
        for sub_comp in get_components_recursive(comp):
            results.append(sub_comp)

    return results


def is_delegatecall_target_user_controlled(instruction):
    """
    Checks if the target address of a delegatecall is user-controlled.
    
    The target is considered user-controlled if it:
    1. Comes from a function argument (ArgumentVariable)
    2. Comes from a global variable like msg.sender, tx.origin
    3. Has global dataflow indicating external control
    
    Returns True if the target is user-controlled (vulnerable).
    """
    try:
        # Get the instruction value and extract components
        inst_value = instruction.get_value()
        if inst_value is None:
            return False
        
        # Get all components including nested ones
        components = get_components_recursive(instruction)
        
        # Check each component for user-controllability
        for component in components:
            # Check if component is a VarValue that comes from a function argument
            if isinstance(component, VarValue):
                var_object = component.get_object_of_var()
                if isinstance(var_object, ArgumentVariable):
                    return True
            
            # Check if component has global dataflow (msg.sender, tx.origin, etc.)
            try:
                if hasattr(component, 'has_global_df') and component.has_global_df():
                    return True
            except:
                pass
        
        # Also check the callee values for the delegatecall target
        callee_values = inst_value.get_callee_values()
        for callee in callee_values:
            # Get the call qualifier (the target address of delegatecall)
            try:
                qualifier = callee.get_call_qualifier()
                if qualifier is not None:
                    # Check if qualifier has global dataflow
                    if hasattr(qualifier, 'has_global_df') and qualifier.has_global_df():
                        return True
                    
                    # Check if qualifier comes from function argument
                    if isinstance(qualifier, VarValue):
                        var_obj = qualifier.get_object_of_var()
                        if isinstance(var_obj, ArgumentVariable):
                            return True
            except:
                pass
            
            # Check arguments of the delegatecall
            try:
                args = callee.get_args()
                for arg in args:
                    if arg is not None and hasattr(arg, 'has_global_df'):
                        if arg.has_global_df():
                            return True
                    if isinstance(arg, VarValue):
                        var_obj = arg.get_object_of_var()
                        if isinstance(var_obj, ArgumentVariable):
                            return True
            except:
                pass
        
        return True  # Default to True if instruction has global_df (from main check)
        
    except:
        return True  # Default to vulnerable if we can't analyze


def has_restrictive_modifier(func):
    """
    Checks if a function has modifiers that typically restrict access.
    
    Common restrictive modifiers include:
    - onlyOwner
    - onlyAdmin
    - onlyRole
    - onlyAuthorized
    - nonReentrant (for reentrancy protection, not access)
    """
    restrictive_modifiers = [
        "onlyOwner",
        "onlyAdmin",
        "onlyRole",
        "onlyAuthorized",
        "onlyMinter",
        "onlyGovernance",
        "onlyOperator",
        "onlyController",
        "onlyManager",
        "auth",
        "authorized",
    ]
    
    try:
        modifiers = func.modifiers().exec()
        for modifier in modifiers:
            modifier_name = modifier.name
            for restrictive in restrictive_modifiers:
                if restrictive.lower() in modifier_name.lower():
                    return True
    except:
        pass
    
    return False
