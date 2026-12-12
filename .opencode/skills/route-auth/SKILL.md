---
name: route-auth
description: Extract Flask and FastAPI routes and decide whether each has visible auth
---

## Routes
- Flask: `@app.route(path, methods=[...])` (default GET), `@bp.get/post/put/patch/delete`.
- FastAPI: `@app.get/...`, `@router.get/...`, `@router.api_route(..., methods=[...])`.
- Include prefixes from `Blueprint(url_prefix=)` and `APIRouter(prefix=)` in the same file.

## Auth evidence
- Flask decorators: login_required, jwt_required, auth.login_required.
- Flask: a `before_request` function in the file that checks the user and aborts.
- FastAPI: `Depends(x)` or `Security(x)` in a parameter default or `Annotated[...]`,
  `dependencies=[...]` on the route, router or app.
- Names that count as auth are configurable. `Depends(get_db)` is NOT auth.

## Status
Protected, Unprotected, or Unknown (for example a custom decorator or a router from another file).
Report missing auth only for Unprotected, and only if the method changes state or the
handler reaches a database or file sink. Say "no visible auth", never "vulnerable".

## Sources
Path, query and body parameters of a handler. Exclude parameters injected by Depends.
`flask.request.{args,form,json,values,cookies,headers,files}` and `get_json()`.
