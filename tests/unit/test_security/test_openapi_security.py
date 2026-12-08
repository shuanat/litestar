"""How security configs document the operations they protect (issue #3013)."""

import re
from typing import Any, Optional

import pytest

from litestar import Controller, Litestar, Router, get, route
from litestar.exceptions import ImproperlyConfiguredException
from litestar.middleware._utils import provably_bypassed, should_bypass_middleware
from litestar.middleware.session.server_side import ServerSideSessionConfig
from litestar.openapi import OpenAPIConfig
from litestar.openapi.spec import Components, SecurityScheme
from litestar.security.jwt import JWTAuth
from litestar.security.session_auth import SessionAuth
from litestar.testing import TestClient

BEARER = {"BearerToken": []}
COOKIE = {"sessionCookie": []}


def retrieve_user(*_: Any) -> None:
    return None


def jwt_auth(**kwargs: Any) -> JWTAuth[Any]:
    return JWTAuth[Any](token_secret="secret", retrieve_user_handler=retrieve_user, **kwargs)  # type: ignore[arg-type, misc]


def operations(app: Litestar) -> dict[str, Any]:
    """Map ``"METHOD /path"`` to the operation's ``security``.

    ``None`` means the operation is not secured at all; an operation without its own ``security`` that inherits a
    document-level one maps to ``"<document security>"``.
    """
    schema = app.openapi_schema.to_schema()
    inherited = "<document security>" if schema.get("security") else None
    return {
        f"{method.upper()} {path}": operation.get("security", inherited)
        for path, item in schema["paths"].items()
        for method, operation in item.items()
        if method in {"get", "head", "post", "options"}
    }


@get("/private")
async def private() -> None: ...


@get("/opt-out", opt={"exclude_from_auth": True})
async def opt_out() -> None: ...


@get("/pub/page")
async def pub_page() -> None: ...


@get("/items/{item_id:int}")
async def item(item_id: int) -> None: ...


@route("/multi", http_method=["GET", "HEAD"])
async def multi() -> None: ...


def test_excluded_operations_are_documented_as_not_secured() -> None:
    app = Litestar(
        [private, opt_out, pub_page, item, multi],
        on_app_init=[jwt_auth(exclude=["^/pub/"], exclude_http_methods=["HEAD"]).on_app_init],
    )

    assert operations(app) == {
        "GET /private": [BEARER],
        "GET /opt-out": None,  # opt key
        "GET /pub/page": None,  # path pattern
        "GET /items/{item_id}": [BEARER],
        "GET /multi": [BEARER],
        "HEAD /multi": None,  # http method
    }
    assert "security" not in app.openapi_schema.to_schema()


def test_exclude_pattern_on_parametrized_path_stays_documented_as_secured() -> None:
    # the pattern may exclude only some values of the parameter, so "not secured" cannot be proven
    app = Litestar([item], on_app_init=[jwt_auth(exclude=["^/items/(?!5)"]).on_app_init])

    assert operations(app) == {"GET /items/{item_id}": [BEARER]}


def test_opt_on_controller_and_router_layers() -> None:
    class Ctrl(Controller):
        path = "/c"
        opt = {"exclude_from_auth": True}

        @get("/x")
        async def x(self) -> None: ...

    app = Litestar(
        [Ctrl, Router("/r", route_handlers=[private], opt={"exclude_from_auth": True})],
        on_app_init=[jwt_auth().on_app_init],
    )

    assert operations(app) == {"GET /c/x": None, "GET /r/private": None}


def test_pattern_is_matched_against_full_path_with_router_prefix() -> None:
    app = Litestar(
        [Router("/api", route_handlers=[pub_page, private])], on_app_init=[jwt_auth(exclude=["^/api/pub/"]).on_app_init]
    )

    assert operations(app) == {"GET /api/pub/page": None, "GET /api/private": [BEARER]}


def test_explicit_handler_security_wins() -> None:
    @get("/custom", security=[{"Custom": []}])
    async def custom() -> None: ...

    app = Litestar([custom], on_app_init=[jwt_auth().on_app_init])

    assert operations(app) == {"GET /custom": [{"Custom": []}]}


def test_user_document_level_security_is_kept_on_protected_operations() -> None:
    app = Litestar(
        [private, opt_out],
        on_app_init=[jwt_auth().on_app_init],
        openapi_config=OpenAPIConfig(title="t", version="1", security=[{"UserRoot": []}]),
    )

    assert app.openapi_schema.to_schema()["security"] == [{"UserRoot": []}]
    # an operation-level value replaces the document-level one, so it has to repeat it; excluded operations still
    # inherit the user's own document-level requirement
    assert operations(app) == {"GET /private": [{"UserRoot": []}, BEARER], "GET /opt-out": "<document security>"}


def test_two_configs_are_excluded_independently() -> None:
    session_auth = SessionAuth[Any, Any](
        retrieve_user_handler=retrieve_user, session_backend_config=ServerSideSessionConfig(), exclude=["^/pub/"]
    )
    app = Litestar([private, pub_page], on_app_init=[jwt_auth().on_app_init, session_auth.on_app_init])

    assert operations(app) == {"GET /private": [BEARER, COOKIE], "GET /pub/page": [BEARER]}
    assert set(app.openapi_schema.to_schema()["components"]["securitySchemes"]) == {"BearerToken", "sessionCookie"}


def test_same_scheme_from_two_configs_raises() -> None:
    app = Litestar([private], on_app_init=[jwt_auth().on_app_init, jwt_auth().on_app_init])

    with pytest.raises(ImproperlyConfiguredException, match="BearerToken"):
        app.openapi_schema


def test_same_scheme_name_with_different_definition_raises() -> None:
    config = OpenAPIConfig(
        title="t",
        version="1",
        components=Components(security_schemes={"BearerToken": SecurityScheme(type="http", scheme="basic")}),
    )
    app = Litestar([private], on_app_init=[jwt_auth().on_app_init], openapi_config=config)

    with pytest.raises(ImproperlyConfiguredException, match="BearerToken"):
        app.openapi_schema


def test_schema_is_stable_when_built_twice() -> None:
    config = OpenAPIConfig(title="t", version="1", security=[{"UserRoot": []}])
    app = Litestar([private], on_app_init=[jwt_auth().on_app_init], openapi_config=config)

    first = app.openapi_schema.to_schema()
    app._openapi_schema = None
    second = app.openapi_schema.to_schema()

    assert first == second
    assert config.security == [{"UserRoot": []}]


def test_document_security_replaced_by_a_later_init_hook_is_respected() -> None:
    def replace_openapi_config(app_config: Any) -> Any:
        app_config.openapi_config = OpenAPIConfig(title="t", version="1", security=[{"Late": []}])
        return app_config

    app = Litestar(
        [private, opt_out],
        on_app_init=[jwt_auth().on_app_init, replace_openapi_config],
        openapi_config=OpenAPIConfig(title="t", version="1"),
    )

    assert operations(app) == {"GET /private": [{"Late": []}, BEARER], "GET /opt-out": "<document security>"}


def test_requirement_already_in_document_security_is_not_repeated() -> None:
    app = Litestar(
        [private],
        on_app_init=[jwt_auth().on_app_init],
        openapi_config=OpenAPIConfig(title="t", version="1", security=[BEARER]),
    )

    assert operations(app) == {"GET /private": [BEARER]}


def test_layer_security_is_left_to_the_user_while_enforcement_stays() -> None:
    @get("/own", security=[{"Own": []}])
    async def own() -> None: ...

    app = Litestar(
        [own, Router("/r", route_handlers=[private], security=[{"RouterSec": []}])],
        on_app_init=[jwt_auth().on_app_init],
    )

    assert operations(app) == {"GET /own": [{"Own": []}], "GET /r/private": [{"RouterSec": []}]}
    with TestClient(app) as client:
        assert client.get("/own").status_code == 401
        assert client.get("/r/private").status_code == 401


def test_no_openapi_config_registers_nothing() -> None:
    app = Litestar([private], on_app_init=[jwt_auth().on_app_init], openapi_config=None)

    assert app.openapi_config is None


class _Scope(dict):  # type: ignore[type-arg]
    pass


class _Handler:
    def __init__(self, opt: dict[str, Any]) -> None:
        self.opt = opt


@pytest.mark.parametrize("opt", [{}, {"exclude_from_auth": True}, {"exclude_from_auth": False}, {"other": True}])
@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "POST"])
@pytest.mark.parametrize("path", ["/", "/pub/page", "/private", "/pub"])
@pytest.mark.parametrize("pattern", [None, re.compile("^/pub/"), re.compile("private")])
@pytest.mark.parametrize("methods", [None, ["HEAD"], ["OPTIONS", "HEAD"]])
def test_static_predicate_agrees_with_runtime_for_literal_paths(
    opt: dict[str, Any], method: str, path: str, pattern: Optional[re.Pattern], methods: Optional[list[str]]
) -> None:
    """For paths without parameters the static answer must equal the runtime one."""
    scope: Any = _Scope(type="http", method=method, path=path, route_handler=_Handler(opt))
    kwargs: Any = {
        "exclude_http_methods": methods,
        "exclude_opt_key": "exclude_from_auth",
        "exclude_path_pattern": pattern,
    }

    assert provably_bypassed(http_method=method, path=path, opt=opt, **kwargs) == should_bypass_middleware(
        scope=scope, scopes={"http"}, **kwargs
    )


def test_static_predicate_never_claims_more_than_runtime_for_parametrized_paths() -> None:
    pattern = re.compile("^/items/(?!5)")
    kwargs: Any = {
        "exclude_http_methods": None,
        "exclude_opt_key": "exclude_from_auth",
        "exclude_path_pattern": pattern,
    }

    assert not provably_bypassed(http_method="GET", path="/items/{item_id}", opt={}, **kwargs)
    assert provably_bypassed(http_method="GET", path="/items/{item_id}", opt={"exclude_from_auth": True}, **kwargs)


def test_documentation_matches_enforcement() -> None:
    """An operation is documented as not secured exactly when a request without credentials gets through."""

    app = Litestar(
        [private, opt_out, pub_page, item, multi, Router("/api", route_handlers=[pub_page])],
        on_app_init=[
            jwt_auth(exclude=["^/pub/", "^/api/pub/", r"^/items/\d+$"], exclude_http_methods=["HEAD"]).on_app_init
        ],
    )
    documented = operations(app)
    paths = {
        "GET /private": "/private",
        "GET /opt-out": "/opt-out",
        "GET /pub/page": "/pub/page",
        "GET /api/pub/page": "/api/pub/page",
        "GET /multi": "/multi",
        "HEAD /multi": "/multi",
    }

    with TestClient(app) as client:
        for operation, url in paths.items():
            method = operation.split()[0]
            enforced = client.request(method, url).status_code == 401
            assert (documented[operation] is not None) == enforced, operation
        # never claims "not secured" for an operation that is enforced
        assert client.get("/items/1").status_code != 401  # excluded at runtime by the pattern
    assert documented["GET /items/{item_id}"] is not None  # conservative: parametrized path


def test_scopes_without_http_document_http_operations_as_not_secured() -> None:
    app = Litestar([private], on_app_init=[jwt_auth(scopes={"websocket"}).on_app_init])

    assert operations(app) == {"GET /private": None}
    with TestClient(app) as client:
        assert client.get("/private").status_code != 401


def test_jwt_header_and_cookie_auth_need_distinct_scheme_names() -> None:
    from litestar.security.jwt import JWTCookieAuth

    def cookie_auth(**kwargs: Any) -> JWTCookieAuth[Any]:
        return JWTCookieAuth[Any](token_secret="secret", retrieve_user_handler=retrieve_user, **kwargs)  # type: ignore[arg-type, misc]

    clashing = Litestar([private], on_app_init=[jwt_auth().on_app_init, cookie_auth().on_app_init])
    with pytest.raises(ImproperlyConfiguredException, match="BearerToken"):
        clashing.openapi_schema

    app = Litestar(
        [private],
        on_app_init=[jwt_auth().on_app_init, cookie_auth(openapi_security_scheme_name="CookieToken").on_app_init],
    )
    assert operations(app) == {"GET /private": [BEARER, {"CookieToken": []}]}
