from typing import Any, Dict, List, Optional
from modules.http_client import send_http_request

DEFAULT_PATHS = [
    "/health",
    "/api/users/1",
    "/api/users/2",
    "/api/admin/users",
]
DEFAULT_METHODS = ["GET", "HEAD", "OPTIONS"]

def run_recon(
    base_url: str,
    paths: Optional[List[str]] = None,
    methods: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Realiza reconocimiento usando únicamente métodos HTTP de solo lectura."""
    target_paths = DEFAULT_PATHS if paths is None else paths
    target_methods = DEFAULT_METHODS if methods is None else methods
    normalized_methods = [method.upper() for method in target_methods]
    unsafe_methods = set(normalized_methods) - set(DEFAULT_METHODS)
    if unsafe_methods:
        raise ValueError(
            "El reconocimiento solo permite métodos de lectura: GET, HEAD y OPTIONS."
        )

    findings: List[Dict[str, Any]] = []
    normalized_base_url = base_url.rstrip("/")

    for path in target_paths:
        clean_path = f"/{path.lstrip('/')}"
        url = f"{normalized_base_url}{clean_path}"
        supported_methods: List[str] = []
        status_by_method: Dict[str, int] = {}

        for normalized_method in normalized_methods:
            status, _, _ = send_http_request(url, method=normalized_method)
            status_by_method[normalized_method] = status
            if 200 <= status < 500 and status not in (404, 405, 501):
                supported_methods.append(normalized_method)

        findings.append(
            {
                "endpoint": clean_path,
                "active_methods": supported_methods,
                "status_by_method": status_by_method,
            }
        )

    return findings