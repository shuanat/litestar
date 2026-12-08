Excluding and including endpoints
=================================

Please make sure you read the :doc:`security backends documentation </usage/security/security-backends>` first for
learning how to set up a security backend. This section focuses on configuring the ``exclude`` rule for those backends.

There are multiple ways for including or excluding endpoints in the authentication flow. The default rules are
configured in the ``Auth`` object used (subclass of :class:`~.security.base.AbstractSecurityConfig`). The examples
below use :class:`~.security.session_auth.auth.SessionAuth` but it is the same for :class:`~.security.jwt.auth.JWTAuth`
and :class:`~.security.jwt.auth.JWTCookieAuth`.

Excluding routes
--------------------

The ``exclude`` argument takes a :class:`string <str>` or :class:`list` of :class:`strings <str>` that are interpreted
as regex patterns matched against the full path. Because the patterns are not implicitly anchored, a pattern like
``/schema`` would match *any* path containing ``/schema``, not just paths that start with it. To match only paths that
start with a given prefix, anchor the pattern with ``^``. For example, the configuration below would apply
authentication to all endpoints except those where the route starts with ``/login``, ``/signup``, or ``/schema``.
Thus, one does not have to exclude ``/schema/swagger`` as well — it is covered by the ``^/schema`` pattern.

.. danger::

    Passing ``/`` will disable authentication for all routes, since, as a regex, it
    matches *every* path.

.. code-block:: python

    session_auth = SessionAuth[User, ServerSideSessionBackend](
        retrieve_user_handler=retrieve_user_handler,
        # we must pass a config for a session backend.
        # all session backends are supported
        session_backend_config=ServerSideSessionConfig(),
        # exclude any URLs that should not have authentication.
        # We exclude the documentation URLs, signup and login.
        exclude=[r"^/login", r"^/signup", r"^/schema"],
    )
    ...

Including routes
----------------

Since the exclusion rules are evaluated as regex, it is possible to pass a rule that inverts exclusion - meaning, no
path but the one specified in the pattern will be protected by authentication. In the example below, only endpoints
under the ``/secured`` route will require authentication - all other routes do not.

.. code-block:: python

    ...
    session_auth = SessionAuth[User, ServerSideSessionBackend](
        retrieve_user_handler=retrieve_user_handler,
        # we must pass a config for a session backend.
        # all session backends are supported
        session_backend_config=ServerSideSessionConfig(),
        # exclude any URLs that should not have authentication.
        # We exclude the documentation URLs, signup and login.
        exclude=[r"^(?!.*\/secured$).*$"],
    )
    ...

Exclude from auth
--------------------
Sometimes, you might want to apply authentication to all endpoints under a route but a few selected. In this case, you
can pass ``exclude_from_auth=True`` to the route handler as shown below.

.. code-block:: python

    ...
    @get("/secured")
    def secured_route() -> Any:
        ...

    @get("/unsecured", exclude_from_auth=True)
    def unsecured_route() -> Any:
        ...
    ...

You can set an alternative option key in the security configuration, e.g., you can use ``no_auth`` instead of
``exclude_from_auth``.

.. code-block:: python

    ...
    @get("/secured")
    def secured_route() -> Any:
        ...

    @get("/unsecured", no_auth=True)
    def unsecured_route() -> Any:
        ...

    session_auth = SessionAuth[User, ServerSideSessionBackend](
        retrieve_user_handler=retrieve_user_handler,
        # we must pass a config for a session backend.
        # all session backends are supported
        session_backend_config=ServerSideSessionConfig(),
        # exclude any URLs that should not have authentication.
        # We exclude the documentation URLs, signup and login.
        exclude=[r"^/login", r"^/signup", r"^/schema"],
        exclude_opt_key="no_auth"  # default value is `exclude_from_auth`
    )
    ...

Effect on the OpenAPI documentation
-----------------------------------

The security requirement of a backend is added to the operations it protects, not to the document as a whole. An
operation is left without it if it is excluded for *every* request, which Litestar can establish from

- the ``exclude_opt_key`` set to a truthy value in ``opt`` of the handler, or of its controller, router or app,
- an HTTP method listed in ``exclude_http_methods``, and
- an ``exclude`` pattern matching the path of the operation, and
- ``scopes`` that do not include ``http``.

An ``exclude`` pattern is matched against the path of the operation only if that path has no parameters. For a path
such as ``/items/{item_id}`` a pattern may exclude only some of the values of the parameter, so the operation stays
documented as secured. Use ``exclude_opt_key`` to document such an operation as not secured.

Not secured here means only that the authentication middleware of the backend lets the request through; guards and
other middleware can still reject it.

Some limitations to be aware of:

- ``security`` set on a handler, controller or router is taken as the complete description of the operation, and the
  requirement of the backend is not added to it, even though the authentication middleware still runs.
- :attr:`OpenAPIConfig.security <litestar.openapi.OpenAPIConfig.security>` is inherited by operations that do not set
  their own ``security``, including excluded ones. It is repeated, together with the requirement of the backend, on
  the operations that are protected.
- With more than one security backend, the requirements are documented as alternatives, whereas the middleware of
  every backend applies to a request.
- Only backends added through their ``on_app_init`` are documented; a middleware set up on a router or controller by
  hand is not.
- The documentation follows the ``exclude``, ``exclude_opt_key``, ``exclude_http_methods`` and ``scopes`` attributes of
  the backend. A subclass that passes different rules to its middleware has to keep them in sync.
- Every backend adds a security scheme to the document, and the names have to be unique. :class:`~.security.jwt.auth.JWTAuth`
  and :class:`~.security.jwt.auth.JWTCookieAuth` both default to ``BearerToken``, so when they are used together, set
  ``openapi_security_scheme_name`` on one of them.
