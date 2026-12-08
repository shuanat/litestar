from __future__ import annotations

import re
from re import Pattern
from typing import TYPE_CHECKING, Any, cast

from litestar.enums import ScopeType
from litestar.exceptions import ImproperlyConfiguredException

__all__ = ("build_exclude_path_pattern", "provably_bypassed", "should_bypass_middleware")

from litestar.utils.warnings import warn_middleware_excluded_on_all_routes

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from litestar.types import Method, Scope, Scopes


def build_exclude_path_pattern(
    *,
    exclude: str | Iterable[str] | None = None,
    middleware_cls: type | None = None,
    warn: bool = True,
) -> Pattern | None:
    """Build single path pattern from list of patterns to opt-out from middleware processing.

    Args:
        exclude: A pattern or a list of patterns.
        middleware_cls: Middleware class this is being called from - used for creating
            more informative warnings
        warn: Whether to warn if the pattern matches all paths

    Returns:
        An optional pattern to match against scope["path"] to opt-out from middleware processing.
    """
    if exclude is None:
        return None

    try:
        pattern = re.compile("|".join(exclude)) if not isinstance(exclude, str) else re.compile(exclude)
        if warn and pattern.match("/") and pattern.match("/982c7064-6ac7-44b7-9be5-07a2ff6d8a92"):
            # match a UUID to ensure that it matches paths greedily and not just a literal /
            warn_middleware_excluded_on_all_routes(pattern, middleware_cls=middleware_cls)
        return pattern

    except re.error as e:  # pragma: no cover
        raise ImproperlyConfiguredException(
            "Unable to compile exclude patterns for middleware. Please make sure you passed a valid regular expression."
        ) from e


def match_exclude_path(exclude_path_pattern: Pattern, scope: Scope) -> bool:
    return bool(
        exclude_path_pattern.findall(
            scope["raw_path"].decode()
            if getattr(scope.get("route_handler", None), "is_mount", False)
            else scope["path"]
        )
    )


def bypassed_by_scope_type(scope_type: str, scopes: Scopes) -> bool:
    return scope_type not in scopes


def bypassed_by_opt(opt: Mapping[str, Any], exclude_opt_key: str | None) -> bool:
    return bool(exclude_opt_key and opt.get(exclude_opt_key))


def bypassed_by_method(method: str | None, exclude_http_methods: Sequence[Method] | None) -> bool:
    return bool(exclude_http_methods and method in exclude_http_methods)


def should_bypass_middleware(
    *,
    exclude_http_methods: Sequence[Method] | None = None,
    exclude_opt_key: str | None = None,
    exclude_path_pattern: Pattern | None = None,
    scope: Scope,
    scopes: Scopes,
) -> bool:
    """Determine whether a middleware should be bypassed.

    Args:
        exclude_http_methods: A sequence of http methods that do not require authentication.
        exclude_opt_key: Key in ``opt`` with which a route handler can "opt-out" of a middleware.
        exclude_path_pattern: If this pattern matches scope["path"], the middleware should be bypassed.
        scope: The ASGI scope.
        scopes: A set with the ASGI scope types that are supported by the middleware.

    Returns:
        A boolean indicating if a middleware should be bypassed
    """
    if bypassed_by_scope_type(scope["type"], scopes):
        return True

    if (route_handler := scope.get("route_handler")) is not None and bypassed_by_opt(
        route_handler.opt, exclude_opt_key
    ):
        return True

    if bypassed_by_method(cast("str | None", scope.get("method")), exclude_http_methods):
        return True

    return exclude_path_pattern is not None and match_exclude_path(exclude_path_pattern, scope)


def provably_bypassed(
    *,
    http_method: str,
    path: str,
    opt: Mapping[str, Any],
    exclude_http_methods: Sequence[Method] | None = None,
    exclude_opt_key: str | None = None,
    exclude_path_pattern: Pattern | None = None,
    scopes: Scopes | None = None,
) -> bool:
    """Statically decide whether *every* request to an operation bypasses a middleware.

    The conservative counterpart of :func:`should_bypass_middleware`: ``True`` only if the
    bypass is certain; ``False`` means "bypassed" is not proven. The path pattern is only
    consulted for paths without parameters, where the request path equals ``path``.
    """
    return (
        bool(scopes and bypassed_by_scope_type(ScopeType.HTTP, scopes))
        or bypassed_by_opt(opt, exclude_opt_key)
        or bypassed_by_method(http_method, exclude_http_methods)
        or bool(exclude_path_pattern and "{" not in path and exclude_path_pattern.findall(path))
    )
