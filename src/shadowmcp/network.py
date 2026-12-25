"""Pin outbound HTTPS to a verified public address, keeping the TLS hostname."""
from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit

import httpx


def public_endpoint(url: str) -> tuple[httpx.URL, dict[str, str], dict[str, Any]]:
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or "\\" in url):
        raise ValueError("A public HTTPS endpoint without user information is required")
    endpoint = httpx.URL(url)
    host = endpoint.raw_host.decode("ascii")
    try:
        answers = socket.getaddrinfo(host, endpoint.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Endpoint host could not be resolved") from exc
    if not answers:
        raise ValueError("Endpoint host did not resolve")
    for answer in answers:
        address = ipaddress.ip_address(answer[4][0])
        if not address.is_global or address.is_multicast or address.is_reserved or getattr(address, "ipv4_mapped", None):
            raise ValueError("Endpoint resolves to a non-public address")
    return (endpoint.copy_with(host=str(answers[0][4][0])), {"Host": endpoint.netloc.decode("ascii")},
            {"sni_hostname": host})


def post_json(client: httpx.Client, url: str, body: dict[str, Any], headers: dict[str, str],
              *, local: bool = False) -> httpx.Response:
    if local:
        endpoint = httpx.URL(url)
        if endpoint.host not in {"localhost", "127.0.0.1", "::1"} or endpoint.scheme not in {"http", "https"}:
            raise ValueError("Ollama must be local")
        return client.post(endpoint.copy_with(host="127.0.0.1") if endpoint.host == "localhost" else endpoint,
                           json=body, headers=headers)
    remote, authority, tls = public_endpoint(url)
    return client.post(remote, headers={**headers, **authority}, extensions=tls, json=body)
