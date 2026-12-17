import json
import urllib.request
import urllib.error
from typing import Any, Dict, Optional, Tuple

def send_http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 8,) -> Tuple[int, Any , Dict[str, str]]:
    
    """ENVIA UNA PETICION HTTP NATIVA"""
    req_headers = dict(headers) if headers else {}
    data: Optional[bytes] = None

    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())

    try: 
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = _try_parse_json(raw)
            return resp.status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as err: 
        raw = err.read().decode("utf-8", errors="replace")
        parsed = _try_parse_json(raw)
        return err.code, parsed, dict(err.headers)
    except urllib.error.URLError as err:
        return 0, {"error": f"Error de conexión: {err.reason}"}, {}
    except Exception as err:  
        return 0, {"error": f"Error inesperado: {err}"}, {}



def _try_parse_json(raw: str) -> Any:
    """ Intenta Parsear el JSON"""
    if not raw.strip():
        return {}
    try: 
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw_text": raw}