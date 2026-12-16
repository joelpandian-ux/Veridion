"""Authentication and role-based access control (NFR-04)."""

from uecp.auth.principal import ROLES, Permission, Principal, has_permission
from uecp.auth.tokens import AuthError, TokenIssuer

__all__ = ["ROLES", "AuthError", "Permission", "Principal", "TokenIssuer", "has_permission"]
