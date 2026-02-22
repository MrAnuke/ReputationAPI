"""
Module for emergency mode management
"""
_emergency_mode = False


def get_emergency_mode() -> bool:
    """Get emergency mode status"""
    return _emergency_mode


def set_emergency_mode(enabled: bool) -> None:
    """Set emergency mode status"""
    global _emergency_mode
    _emergency_mode = enabled



