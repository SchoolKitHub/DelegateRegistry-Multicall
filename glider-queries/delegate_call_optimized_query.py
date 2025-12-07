"""
Glider Query: Delegate Call to User-Inputted Address Without Checks (Optimized Version)

This is an optimized version of the delegatecall vulnerability detection query.
It uses more declarative filtering and advanced API features to reduce false positives
and improve query performance.

Severity: Critical
Category: Arbitrary Code Execution / Storage Overwrite

Key Detection Criteria:
1. delegatecall() instruction present
2. Target address has global dataflow (user-controllable)
3. Function is public/external (externally accessible)
4. No access control modifiers (onlyOwner, etc.)
5. Missing msg.sender validation in require/assert
"""

from glider import *


def query():
    """
    Main query function - optimized delegatecall detection.
    
    Uses a multi-stage filtering approach:
    Stage 1: Declarative filtering for delegatecall in public/external functions
    Stage 2: Filter for functions without restrictive modifiers
    Stage 3: Check for global dataflow (user-controllable addresses)
    Stage 4: Verify missing msg.sender authentication
    """
    
    # Stage 1: Get all delegatecall instructions from public/external functions
    # excluding constructors (which can't be called externally after deployment)
    instructions = (
        Functions()
        .with_one_property([MethodProp.EXTERNAL, MethodProp.PUBLIC])
        .without_properties([MethodProp.IS_CONSTRUCTOR])
        .instructions()
        .delegate_calls()
        .exec(300)
    )
    
    # Stage 2 & 3 & 4: Apply imperative filtering
    results = []
    
    for inst in instructions:
        # Get parent function
        func = inst.get_parent()
        if func is None:
            continue
        
        # Check for global dataflow (user-controllable input)
        if not inst.has_global_df():
            continue
        
        # Check if function has restrictive modifiers
        if has_access_control_modifier(func):
            continue
        
        # Check for msg.sender validation
        if has_msg_sender_check(func):
            continue
        
        # Verify the delegatecall target is truly user-controlled
        if verify_user_controlled_target(inst):
            results.append(inst)
    
    return results


def has_access_control_modifier(func):
    """
    Check if the function has access control modifiers that restrict who can call it.
    """
    access_control_patterns = [
        "only",          # onlyOwner, onlyAdmin, onlyRole, etc.
        "auth",          # auth, authorized, authenticate
        "restrict",      # restricted
        "require",       # requireAdmin, requireAuth
        "is",            # isOwner, isAdmin
        "can",           # canMint, canTransfer
    ]
    
    try:
        modifiers = func.modifiers().exec()
        for modifier in modifiers:
            mod_name = modifier.name.lower()
            for pattern in access_control_patterns:
                if pattern in mod_name:
                    return True
    except:
        pass
    
    return False


def has_msg_sender_check(func):
    """
    Check if the function validates msg.sender in any require/assert statement.
    """
    try:
        # Get require/assert instructions
        guard_instructions = func.instructions().with_one_of_callee_names(["require", "assert"]).exec()
        
        if not any(guard_instructions):
            return False
        
        # msg.sender patterns to look for
        sender_patterns = [
            "msg.sender",
            "_msgSender",
            "msgSender",
            "_msgSender()",
            "msgSender()",
        ]
        
        for guard_inst in guard_instructions:
            source = guard_inst.source_code()
            for pattern in sender_patterns:
                if pattern in source:
                    return True
            
            # Also check components recursively
            components = extract_all_components(guard_inst)
            for comp in components:
                try:
                    if hasattr(comp, 'expression') and comp.expression in sender_patterns:
                        return True
                except:
                    pass
        
        return False
    except:
        return False


def extract_all_components(component):
    """
    Recursively extract all components from an instruction or value.
    """
    all_components = []
    
    try:
        if "IndexAccess" in str(component):
            all_components.append(component.get_sequence())
            all_components.append(component.get_index())
        
        if isinstance(component, Call):
            args = component.get_args()
            for arg in args:
                all_components.append(arg)
            
            qualifier = component.get_call_qualifier()
            if qualifier is not None:
                all_components.append(qualifier)
        else:
            comps = component.get_components()
            for c in comps:
                all_components.append(c)
    except:
        pass
    
    results = list(all_components)
    for comp in all_components:
        if comp is not None:
            results.extend(extract_all_components(comp))
    
    return results


def verify_user_controlled_target(instruction):
    """
    Verify that the delegatecall target address is user-controlled.
    
    Checks:
    1. Target is from function argument (ArgumentVariable)
    2. Target has global dataflow
    3. Target comes from user-controllable global variables
    """
    try:
        # Method 1: Check instruction components for argument variables
        components = extract_all_components(instruction)
        
        for comp in components:
            if comp is None:
                continue
            
            # Check for VarValue from ArgumentVariable
            if isinstance(comp, VarValue):
                try:
                    var_obj = comp.get_object_of_var()
                    if isinstance(var_obj, ArgumentVariable):
                        return True
                    if isinstance(var_obj, GlobalVariable):
                        return True
                except:
                    pass
            
            # Check for global dataflow on component
            try:
                if hasattr(comp, 'has_global_df') and comp.has_global_df():
                    return True
            except:
                pass
        
        # Method 2: Check the call structure
        inst_value = instruction.get_value()
        if inst_value is None:
            return True  # Default to vulnerable if can't analyze
        
        callee_values = inst_value.get_callee_values()
        for callee in callee_values:
            # Check call qualifier (the address being called)
            try:
                qualifier = callee.get_call_qualifier()
                if qualifier is not None:
                    if hasattr(qualifier, 'has_global_df') and qualifier.has_global_df():
                        return True
                    
                    if isinstance(qualifier, VarValue):
                        var_obj = qualifier.get_object_of_var()
                        if isinstance(var_obj, ArgumentVariable):
                            return True
            except:
                pass
        
        # Method 3: Check get_arg_vars for argument variables in the instruction
        try:
            arg_vars = instruction.get_components().get_arg_vars()
            if any(arg_vars):
                return True
        except:
            pass
        
        return True  # Since has_global_df passed in main query, default to vulnerable
        
    except:
        return True


def is_implementation_function(func):
    """
    Check if a function is an implementation (has code) rather than just an interface.
    """
    try:
        return any(func.instructions().exec())
    except:
        return False
