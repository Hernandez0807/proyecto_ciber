import base64
import json
from typing import Any, Dict, List, Optional
from modules.http_client import send_http_request


def _build_auth_headers(token: Optional[str]) -> Dict[str, str]:
    """Construye la cabecera Authorization si se suministra un token de prueba."""
    if not token: 
        return {}
    return {"Authorization": f"Bearer {token}"} 
  
def object_level_access(
    base_url: str,
    endpoint_template: str = "/api/users/{id}",
    target_object_id: str = "2",
    token: Optional[str] = None,
    caller_id: Optional[str] = None,
) -> Dict[str, Any]: 
    """Evalúa si el endpoint valida la propiedad del recurso solicitado."""
    endpoint = endpoint_template.replace("{id}", str(target_object_id))
    url = f"{base_url}{endpoint}" 
    headers = _build_auth_headers(token)

    if caller_id is None:
        status, body, _ = send_http_request(url, method="GET", headers=headers)
        returned_id = str(body.get("id")) if isinstance(body, dict) and "id" in body else None
        evidence = (
            f"Respuesta HTTP {status}; falta el ID de la cuenta autenticada para confirmar "
            "si el objeto pertenece a otro usuario."
            if status == 200
            else f"Respuesta HTTP {status}; no se evidencio exposicion directa del objeto."
        )
        result: Dict[str, Any] = {
            "owasp_id": "API1:2023 - BOLA",
            "endpoint": endpoint,
            "method": "GET",
            "status_code": status,
            "vulnerable": False,
            "verification": "inconclusive" if status == 200 else "checked",
            "evidence": evidence,
            "returned_id": returned_id,
        }
        if status == 200:
            result["response_data"] = body
        return result

    if str(caller_id) == str(target_object_id):
        return {
            "owasp_id": "API1:2023 - BOLA",
            "endpoint": endpoint,
            "method": "GET",
            "status_code": None,
            "vulnerable": False,
            "verification": "inconclusive",
            "evidence": "La cuenta autenticada y el objeto solicitado tienen el mismo ID; "
            "se necesita probar un objeto de otro usuario.",
        }

     

    status, body, _ = send_http_request(url, method="GET", headers=headers)
    returned_id = str(body.get("id")) if isinstance(body, dict) and "id" in body else None
    possible_gap = status == 200 and returned_id == str(target_object_id)

    if possible_gap:
        evidence = (
            f"La cuenta autenticada ({caller_id}) recibio el objeto solicitado "
            f"({target_object_id}); revisar la autorizacion de propiedad."
        )
    elif status == 200 and returned_id is None:
        evidence = "Respuesta HTTP 200 sin un ID de objeto verificable."
    elif status == 200:
        evidence = (
            f"Respuesta HTTP 200, pero el ID devuelto ({returned_id}) no coincide con "
            f"el objeto solicitado ({target_object_id}); resultado inconcluso."
        )
    else:
        evidence = f"Respuesta HTTP {status}; no se evidencio exposicion directa del objeto."

    result: Dict[str, Any] = {
        "owasp_id": "API1:2023 - BOLA",
        "endpoint": endpoint,
        "method": "GET",
        "status_code": status,
        "vulnerable": possible_gap,
        "verification": (
            "confirmed"
            if possible_gap
            else "inconclusive"
            if status == 200
            else "checked"
        ),
        "evidence": evidence,
    }
    if possible_gap:
        result["response_data"] = body
    return result


def _decode_jwt_segment(segment: str) -> Optional[Dict[str, Any]]:
    """Decodifica un segmento Base64URL de un JWT si es JSON valido."""
    try:
        padded = segment + "=" * (-len(segment) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        data = json.loads(decoded)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _inspect_token_weakness(token: str) -> Optional[str]:
    """Detecta si el token carece de estructura JWT firmada o expiracion."""
    parts = token.split(".")
    if len(parts) != 3:
        return "token estatico/opaco sin estructura JWT firmada ni expiracion"

    header = _decode_jwt_segment(parts[0])
    payload = _decode_jwt_segment(parts[1])
    if header is None or payload is None:
        return "token con formato no estandar sin claims JWT verificables"

    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not parts[2]:
        return "JWT sin firma criptografica valida (alg=none o firma vacía)"

    if "exp" not in payload:
        return "JWT sin claim de expiracion (exp)"

    return None


def authentication_handling(
    base_url: str,
    endpoint: str = "/api/admin/users",
    sample_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Verifica rechazo de tokens invalidos y ausencia de firma/expiracion en el token."""
    url = f"{base_url}{endpoint}"
    invalid_headers = {"Authorization": "Bearer invalid.invalid.invalid"}
    invalid_status, invalid_body, _ = send_http_request(url, method="GET", headers=invalid_headers)

    if invalid_status == 200:
        return {
            "owasp_id": "API2:2023 - Broken Authentication",
            "endpoint": endpoint,
            "method": "GET",
            "status_code": invalid_status,
            "vulnerable": True,
            "evidence": (
                "Endpoint respondio 200 ante token invalido ('invalid.invalid.invalid'); "
                "revisar verificacion de firma/claims."
            ),
            "response_data": invalid_body,
        }

    if sample_token:
        weakness = _inspect_token_weakness(sample_token)
        if weakness:
            sample_headers = _build_auth_headers(sample_token)
            sample_status, sample_body, _ = send_http_request(url, method="GET", headers=sample_headers)
            if sample_status == 200:
                return {
                    "owasp_id": "API2:2023 - Broken Authentication",
                    "endpoint": endpoint,
                    "method": "GET",
                    "status_code": sample_status,
                    "vulnerable": True,
                    "evidence": (
                        f"El endpoint rechazo un token invalido (HTTP {invalid_status}), "
                        f"pero acepto (HTTP 200) un {weakness}."
                    ),
                    "response_data": sample_body,
                }

    return {
        "owasp_id": "API2:2023 - Broken Authentication",
        "endpoint": endpoint,
        "method": "GET",
        "status_code": invalid_status,
        "vulnerable": False,
        "evidence": (
            f"Endpoint respondio HTTP {invalid_status} ante token invalido; "
            "control de autenticacion activo o recurso no accesible."
        ),
    }

def function_level_access(
    base_url: str,
    endpoint: str = "/api/admin/users",
    method: str = "GET",
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Comprueba el acceso de solo lectura a un recurso administrativo."""
    url = f"{base_url}{endpoint}"
    headers = _build_auth_headers(token)

    status, body, _ = send_http_request(url, method=method.upper(), headers=headers)
    possible_gap = status == 200

    evidence = (
        f"Método {method.upper()} retorno 200 con sesion de prueba; revisar control RBAC."
        if possible_gap
        else f"Método {method.upper()} respondio HTTP {status}; operacion restringida o no disponible."
    )

    result: Dict[str, Any] = {
        "owasp_id": "API5:2023 - BFLA",
        "endpoint": endpoint,
        "method": method.upper(),
        "status_code": status,
        "vulnerable": possible_gap,
        "evidence": evidence,
    }
    if possible_gap:
        result["response_data"] = body
    return result

def run_security_testing(
    base_url: str,
    selected_module: str = "all",
    token: Optional[str] = None,
    caller_id: Optional[str] = None,
    bola_endpoint: str = "/api/users/{id}",
    target_id: str = "2",
    admin_endpoint: str = "/api/admin/users",
) -> List[Dict[str, Any]]:
    """Ejecuta las verificaciones seleccionadas según --module."""
    allowed_modules = {"all", "auth", "bola", "bfla"}
    if selected_module not in allowed_modules:
        raise ValueError(f"Modulo no reconocido: {selected_module}")

    findings: List[Dict[str, Any]] = []
    if selected_module in ("all", "bola"):
        findings.append(
            object_level_access(
                base_url,
                endpoint_template=bola_endpoint,
                target_object_id=target_id,
                caller_id=caller_id,
                token=token,
            )
        )

    if selected_module in ("all", "auth"):
        findings.append(
            authentication_handling(
                base_url,
                endpoint=admin_endpoint,
                sample_token=token,
            )
        )

    if selected_module in ("all", "bfla"):
        findings.append(function_level_access(base_url, endpoint=admin_endpoint, token=token))

    return findings