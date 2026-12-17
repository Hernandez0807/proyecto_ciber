import argparse
from typing import Optional

from modules.ethical_guard import verificar_consentimiento, validar_target
from modules.recon import run_recon
from modules.analyzer import run_security_testing
from modules.reporter import render_report


def parse_arguments() -> argparse.Namespace:

    parser = argparse.ArgumentParser(
        prog="apisec_audit.py",
        description="API SEC audit es una herramienta de auditoría de APIs REST RESTful",
    )

    parser.add_argument(

        "--target",
        default=None,
        help="URL del objetivo autorizado (por ejemplo, http://127.0.0.1:3000)",
    )
    parser.add_argument(

        "--module",
        choices=["all", "auth", "bola", "bfla"],
        default="all",
        help="Módulo OWASP API Security Top 10 a ejecutar",
    )
    parser.add_argument(

        "--accept_terms",
        "--accept-terms",
        action="store_true",
        dest="accept_terms",
        help="Acepta el descargo de responsabilidad ética",
    )
    parser.add_argument(

        "--token",
        default=None,
        help="Token de una cuenta de prueba de bajo privilegio para los módulos BOLA/BFLA",
    )
    parser.add_argument(

        "--caller-id",
        default=None,
        help="ID de la cuenta autenticada de prueba; necesario para confirmar BOLA",
    )
    parser.add_argument(

        "--output",
        default=None,
        help="Ruta del JSON de salida",
    )
    parser.add_argument(

        "--paths",
        nargs="+",
        default=None,
        help="Rutas personalizadas para la fase de reconocimiento",
    )
    parser.add_argument(

        "--bola-endpoint",
        default="/api/users/{id}",
        help="Endpoint para probar BOLA (por defecto: /api/users/{id})",
    )
    parser.add_argument(
        "--target-id",
        default="2",
        help="ID del objeto objetivo para la prueba BOLA (por defecto: 2)",
    )
    parser.add_argument(
        "--admin-endpoint",
        default="/api/admin/users",
        help="Endpoint protegido/administrativo para Auth y BFLA (por defecto: /api/admin/users)",
    )
    return parser.parse_args()

def _prompt_optional(label: str, default: Optional[str] = None) -> Optional[str]:
    """Solicita un valor opcional por terminal mostrando su valor por defecto."""
    suffix = f" [{default}]" if default is not None else " [opcional, Enter para omitir]"
    value = input(f"{label}{suffix}: ").strip()
    return value if value else default


def prompt_interactive_args(args: argparse.Namespace) -> argparse.Namespace:
    """Solicita por terminal los parámetros cuando no se pasa --target."""
    print("\n[*] Modo interactivo: ingresa los parámetros de la auditoría.")

    while not args.target:
        target_input = input("URL del objetivo autorizado (ej. http://127.0.0.1:3000): ").strip()
        if target_input:
            args.target = target_input
        else:
            print("[!] Debes ingresar una URL objetivo.")

    allowed_modules = {"all", "auth", "bola", "bfla"}
    while True:
        module_input = (_prompt_optional("Módulo (all, auth, bola, bfla)", args.module) or "all").lower()
        if module_input in allowed_modules:
            args.module = module_input
            break
        print("[!] Módulo inválido. Elige entre: all, auth, bola, bfla.")

    if args.token is None:
        args.token = _prompt_optional("Token Bearer de prueba")

    if args.caller_id is None and args.module in ("all", "bola"):
        args.caller_id = _prompt_optional("ID de la cuenta autenticada (caller-id)")

    if args.paths is None:
        raw_paths = _prompt_optional("Rutas de reconocimiento separadas por coma")
        if raw_paths:
            args.paths = [p.strip() for p in raw_paths.split(",") if p.strip()]

    if args.module in ("all", "bola"):
        args.bola_endpoint = _prompt_optional("Endpoint BOLA", args.bola_endpoint) or args.bola_endpoint
        args.target_id = _prompt_optional("ID objetivo BOLA", args.target_id) or args.target_id

    if args.module in ("all", "auth", "bfla"):
        args.admin_endpoint = _prompt_optional("Endpoint administrativo/protegido", args.admin_endpoint) or args.admin_endpoint

    if args.output is None:
        args.output = _prompt_optional("Archivo JSON de salida")

    return args


def main() -> None:
    args = parse_arguments()

    # AQUI VERIFICAMOS ETICA
    verificar_consentimiento(args.accept_terms)
    if not args.target:
        args = prompt_interactive_args(args)
    target_validado = validar_target(args.target)

    # RECONOCIMIENTO  de los ENDPOINTS
    print(f"[+] Objetivo validado: {target_validado}")
    print("[*] ejecutando reconocimiento de endpoints ...")

    recon_results = run_recon(target_validado, paths=args.paths)
    # CONTROL DE SEGURIDAD
    for item in recon_results:
        methods_str = ", ".join(item["active_methods"]) if item["active_methods"] else "ninguno"
        print(f"  - {item['endpoint']} -> métodos activos: [{methods_str}]")


    print(f"Ejecutando verificaciones del módulo '{args.module}'")

    findings = run_security_testing(
        base_url=target_validado,
        selected_module=args.module,
        token=args.token,
        caller_id=args.caller_id,
        bola_endpoint=args.bola_endpoint,
        target_id=args.target_id,
        admin_endpoint=args.admin_endpoint,
    )


    print(f"[+] Módulo seleccionado: {args.module}")
    print(f"[+] Archivo de reporte configurado: {args.output}")

    render_report(
        target=target_validado,
        selected_module=args.module,
        recon_results=recon_results,
        findings=findings,
        output_path=args.output,
    )

if __name__ == "__main__":
    main()
