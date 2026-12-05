"""Pytest fixtures providing isolated SQLite DB + socket-free FastAPI route dispatcher."""

from __future__ import annotations

import inspect
import json
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.routing import APIRoute
from pydantic import BaseModel
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.db.base import Base, get_db_session
from app.main import _atee_stub, app


@dataclass
class SimpleResponse:
    status_code: int
    _data: Any

    def json(self) -> Any:
        return self._data


class SyncFastAPIClient:
    """Dispatches requests directly through FastAPI's registered APIRoutes without opening sockets."""

    def __init__(self, fastapi_app):
        self._app = fastapi_app

    def _dispatch(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> SimpleResponse:
        query_params = dict(params or {})
        for route in self._app.routes:
            if not isinstance(route, APIRoute) or method not in route.methods:
                continue
            match = route.path_regex.match(path)
            if not match:
                continue

            path_params = match.groupdict()
            sig = inspect.signature(route.endpoint)
            kwargs: dict[str, Any] = {}
            with ExitStack() as stack:
                for name, param in sig.parameters.items():
                    default = param.default
                    # Handle Depends(...)
                    if hasattr(default, "dependency") and default.dependency is not None:
                        dep_fn = self._app.dependency_overrides.get(
                            default.dependency, default.dependency
                        )
                        dep_sig = inspect.signature(dep_fn)
                        dep_kwargs = {}
                        for dn, dp in dep_sig.parameters.items():
                            if hasattr(dp.default, "dependency") and dp.default.dependency is not None:
                                inner_fn = self._app.dependency_overrides.get(
                                    dp.default.dependency, dp.default.dependency
                                )
                                res = inner_fn()
                                if inspect.isgenerator(res):
                                    val = next(res)
                                    stack.callback(lambda g=res: g.close())
                                    dep_kwargs[dn] = val
                                else:
                                    dep_kwargs[dn] = res
                        res = dep_fn(**dep_kwargs)
                        if inspect.isgenerator(res):
                            val = next(res)
                            stack.callback(lambda g=res: g.close())
                            kwargs[name] = val
                        else:
                            kwargs[name] = res
                    elif name in path_params:
                        kwargs[name] = path_params[name]
                    elif name in query_params or (hasattr(default, "alias") and default.alias in query_params):
                        alias = getattr(default, "alias", None) or name
                        kwargs[name] = query_params[alias]
                    elif hasattr(default, "default"):
                        # FastAPI Query(...) object
                        kwargs[name] = default.default if default.default is not ... else None
                    elif json_body is not None and param.annotation is not inspect.Parameter.empty:
                        ann = param.annotation
                        if isinstance(ann, str):
                            ann = route.endpoint.__globals__.get(ann, ann)
                        if isinstance(ann, type) and issubclass(ann, BaseModel):
                            kwargs[name] = ann.model_validate(json_body)
                        else:
                            kwargs[name] = json_body

                try:
                    result = route.endpoint(**kwargs)
                    encoded = json.loads(json.dumps(jsonable_encoder(result)))
                    return SimpleResponse(
                        status_code=route.status_code or 200,
                        _data=encoded,
                    )
                except HTTPException as exc:
                    return SimpleResponse(
                        status_code=exc.status_code,
                        _data={"detail": exc.detail},
                    )
        return SimpleResponse(status_code=404, _data={"detail": "Not Found"})

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> SimpleResponse:
        return self._dispatch("GET", path, params=params)

    def post(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> SimpleResponse:
        return self._dispatch("POST", path, params=params, json_body=json)


@pytest.fixture()
def client():
    test_engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    _atee_stub._strikes.clear()
    _atee_stub._suspended.clear()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db_session] = override_get_db
    try:
        yield SyncFastAPIClient(app)
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
