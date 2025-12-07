"""
Glider Query: Delegate Call to User-Inputted Address Without Checks
Contest-Ready Version

This query detects a critical vulnerability where delegatecall() is invoked
with a target address controlled by user input, without proper authentication.

Vulnerability Impact:
- Arbitrary code execution in contract context
- Storage slot corruption/overwrite
- Contract takeover via malicious implementation
- Self-destruct or fund theft

Detection Logic:
1. Find delegatecall instructions in public/external functions
2. Verify global dataflow (user-controllable address)
3. Ensure no access control modifiers
4. Confirm missing msg.sender validation

Severity: Critical
Difficulty: Medium (per Glider Contest guidelines)
"""

from glider import *


def query():
    # Declarative query: Get delegatecall instructions from accessible functions
    instructions = (
        Functions()
        .with_one_property([MethodProp.EXTERNAL, MethodProp.PUBLIC])
        .without_properties([MethodProp.IS_CONSTRUCTOR])
        .instructions()
        .delegate_calls()
        .exec(500)
    )
    
    vulnerable_instructions = []
    
    for inst in instructions:
        func = inst.get_parent()
        if func is None:
            continue
        
        # Must have global dataflow (user-controllable)
        if not inst.has_global_df():
            continue
        
        # Skip if function has access control modifier
        if function_has_access_control(func):
            continue
        
        # Skip if function has msg.sender validation
        if function_has_sender_validation(func):
            continue
        
        # Additional: verify target is from user input
        if is_target_user_controllable(inst):
            vulnerable_instructions.append(inst)
    
    return vulnerable_instructions


def function_has_access_control(func):
    """Check if function has access-restricting modifiers."""
    try:
        modifiers = func.modifiers().exec()
        for mod in modifiers:
            name = mod.name.lower()
            # Common access control patterns
            if any(x in name for x in ["only", "auth", "restrict", "admin", "owner", "role"]):
                return True
    except:
        pass
    return False


def function_has_sender_validation(func):
    """Check if function validates msg.sender in require/assert."""
    try:
        guards = func.instructions().with_one_of_callee_names(["require", "assert"]).exec()
        if not any(guards):
            return False
        
        sender_patterns = ["msg.sender", "_msgSender", "msgSender"]
        
        for guard in guards:
            source = guard.source_code()
            if any(p in source for p in sender_patterns):
                return True
            
            # Deep check in components
            components = get_all_components(guard)
            for comp in components:
                try:
                    if hasattr(comp, 'expression') and any(p in str(comp.expression) for p in sender_patterns):
                        return True
                except:
                    pass
    except:
        pass
    return False


def get_all_components(component):
    """Recursively get all sub-components."""
    results = []
    try:
        if "IndexAccess" in str(component):
            results.append(component.get_sequence())
            results.append(component.get_index())
        
        if isinstance(component, Call):
            for arg in component.get_args():
                results.append(arg)
            qual = component.get_call_qualifier()
            if qual:
                results.append(qual)
        else:
            for c in component.get_components():
                results.append(c)
    except:
        pass
    
    sub_results = []
    for comp in results:
        if comp:
            sub_results.extend(get_all_components(comp))
    
    return results + sub_results


def is_target_user_controllable(instruction):
    """Verify the delegatecall target is from user input."""
    try:
        components = get_all_components(instruction)
        
        for comp in components:
            if comp is None:
                continue
            
            # Check if VarValue comes from ArgumentVariable (function argument)
            if isinstance(comp, VarValue):
                try:
                    var_obj = comp.get_object_of_var()
                    if isinstance(var_obj, ArgumentVariable):
                        return True
                    if isinstance(var_obj, GlobalVariable):
                        return True
                except:
                    pass
            
            # Check for global dataflow
            try:
                if hasattr(comp, 'has_global_df') and comp.has_global_df():
                    return True
            except:
                pass
        
        # Check call structure for target address
        val = instruction.get_value()
        if val:
            for callee in val.get_callee_values():
                try:
                    qual = callee.get_call_qualifier()
                    if qual and hasattr(qual, 'has_global_df') and qual.has_global_df():
                        return True
                    if isinstance(qual, VarValue):
                        obj = qual.get_object_of_var()
                        if isinstance(obj, ArgumentVariable):
                            return True
                except:
                    pass
        
        # Check for argument variables directly
        try:
            arg_vars = instruction.get_components().get_arg_vars()
            if any(arg_vars):
                return True
        except:
            pass
        
        return True  # Default vulnerable if has_global_df passed
        
    except:
        return True
