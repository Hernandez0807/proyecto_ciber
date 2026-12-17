import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def build_report_data(
    target: str,
    selected_module: str,
    recon_results: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],) -> Dict[str, Any]:
    """Construye la estructura de datos del reporte de auditoría."""
    vulnerable_count = sum(1 for item in findings if item.get("vulnerable") is True)

    return {
        "audit_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": target,
        "selected_module": selected_module,
        "summary": {
            "endpoints_probed": len(recon_results),
            "checks_executed": len(findings),
            "potential_vulnerabilities": vulnerable_count,
        },
        "reconnaissance": recon_results,
        "findings": findings, }

def print_console_report(report_data: Dict[str, Any]) -> None:
    """Esto imprime un resumen claro de la auditoría en la consola."""
    findings = report_data.get("findings", [])
    summary = report_data.get("summary", {})

    print("\n" + "=" * 70)
    print("RESUMEN DE AUDITORÍA - APISEC-AUDIT CLI")
    print("=" * 70)
    print(f"Objetivo : {report_data.get('target')}")
    print(f"Fecha    : {report_data.get('audit_timestamp')}")
    print(f"Módulo   : {report_data.get('selected_module')}")
    print(
        f"Hallazgos: {summary.get('potential_vulnerabilities', 0)} potenciales "
        f"de {summary.get('checks_executed', 0)} pruebas ejecutadas"
    )
    print("-" * 70)

    if not findings:
        print("No se registraron hallazgos de vulnerabilidad en esta ejecución.")
    else:
        for idx, finding in enumerate(findings, start=1):
            estado = "VULNERABLE" if finding.get("vulnerable") else "NO VULNERABLE / BLOQUEADO"
            owasp_id = finding.get("owasp_id", "N/A")
            method = finding.get("method", "GET")
            endpoint = finding.get("endpoint", "/")
            status_code = finding.get("status_code", 0)
            evidence = finding.get("evidence", "Sin detalle adicional.")
            print(f"[{idx}] {owasp_id} -> {estado}")
            print(f"    Endpoint : {method} {endpoint} (HTTP {status_code})")
            print(f"    Evidencia: {evidence}")
            if finding.get("vulnerable") and "response_data" in finding:
                formatted_data = json.dumps(
                    finding["response_data"], indent=2, ensure_ascii=False
                )
                indented_data = "\n".join(
                    f"      {line}" for line in formatted_data.splitlines()
                )
                print("    Datos obtenidos:")
                print(indented_data)

    print("=" * 70)

def save_json_report(report_data: Dict[str, Any], output_path: str) -> None:
    """Guarda el reporte estructurado en un archivo JSON."""
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=2, ensure_ascii=False)


def render_report(target: str, selected_module: str,recon_results: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    output_path: Optional[str] = None,) -> Dict[str, Any]:    
    """Genera el reporte, lo muestra en consola y opcionalmente lo guarda en JSON."""
    report_data = build_report_data(target, selected_module, recon_results, findings)
    print_console_report(report_data)
  
    if output_path:
        save_json_report(report_data, output_path)
        print(f"[+] Reporte JSON guardado en: {output_path}")

    return report_data