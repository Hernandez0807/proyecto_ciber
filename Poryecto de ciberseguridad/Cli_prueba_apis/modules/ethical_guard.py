import sys
import os 
import platform

from urllib.parse import urlparse

BANNER_ETICO = """
=====================================================================================
DESCARGO DE RESPONSABILIDAD ÉTICA 
=====================================================================================
ATENCIÓN: Esta herramienta de auditoría  ha sido desarrollada con fines estrictamente 
para uso académico en el marco de la materia de Ciberseguridad Ofensiva 
de la Universidad Católica Andrés Bello (UCAB).

Esta PROHIBIDO su ejecución contra activos, redes o APIs que no
cuenten con autorización escrita previa del propietario del sistema.
El uso de este software con fines no autorizadosviola la Ley Especial contra los Delitos
Informáticos.
=====================================================================================
=           =
 ===== =====
   ||   ||
   -------
"""

def limpiar_salida() ->  None:
    if platform.system() == "Windows":
        os.system("cls")  
    else: 
        os.system("clear")


ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_SUBNET_PREFIX = "192.168.56."

def verificar_consentimiento(accept_terms: bool) -> None:
    """Solicita confirmación explícita al usuario si no se usó --accept-terms."""
    if accept_terms:
        return

    print(BANNER_ETICO)
    respuesta = input(
        "¿Declara que posee autorización explícita y ejecutará esta herramienta "
        "únicamente en el entorno de laboratorio validado? (S/N): "
    ).strip().upper()

    if respuesta != "S":
        print("[!] Ejecución cancelada por el usuario.")
        sys.exit(1)

def validar_target(target_url: str) -> str:
    """Valida que la URL objetivo esté dentro del entorno de pruebas permitido."""
    parsed = urlparse(target_url)
    host = parsed.hostname

    if not host:
        print(f"[ERROR DE SEGURIDAD] URL inválida: {target_url}")
        sys.exit(1)

    es_autorizado = (host in ALLOWED_HOSTS) or host.startswith(ALLOWED_SUBNET_PREFIX)
    if not es_autorizado:
        print(
            f"[VIOLACIÓN DE SEGURIDAD] El objetivo '{host}' está fuera de la "
            "subred autorizada para pruebas."
        )
        sys.exit(1)
    return target_url.rstrip("/")