"""Loopback-only console gateway. No arbitrary destinations, redirect following or proxy environment."""

import httpx
from fastapi import FastAPI, Request, Response

app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def forward(request: Request, path: str):
    # forward(): proxy the request to the blue backend — بيمرّر الطلب للباك إند على اللوب باك من غير ريدايركت ولا بروكسي
    data = await request.body()
    if len(data) > 1048576:
        return Response(status_code=413)
    async with httpx.AsyncClient(trust_env=False, timeout=30) as client:
        result = await client.request(
            request.method,
            httpx.URL("http://blue:8000").copy_with(
                path="/" + path, query=request.scope["query_string"]
            ),
            content=data,
            headers={
                k: v
                for k, v in request.headers.items()
                if k in ("authorization", "content-type", "accept")
            },
        )
    return Response(
        result.content,
        status_code=result.status_code,
        headers={
            k: v
            for k, v in result.headers.items()
            if k in ("content-type", "www-authenticate", "location")
        },
    )
