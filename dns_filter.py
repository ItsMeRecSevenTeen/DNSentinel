import socket
import socketserver
import threading
import time
import math
from datetime import datetime, timezone
import requests
from dnslib import DNSRecord, DNSHeader, RR, QTYPE, A, AAAA
import database
import telegram_bot

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 53
UPSTREAM_DNS = ("127.0.0.1", 5353)
FALLBACK_DNS = ("1.1.1.1", 53)

# Dominios con menos de estos días de registro se consideran de alto riesgo
MIN_DOMAIN_AGE_DAYS = 30

# Extensiones abusadas frecuentemente en phishing y estafas
HIGH_RISK_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
    "icu", "buzz", "monster", "rest", "fit", "loan", "work"
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verificacion", "verificar", "seguridad",
    "banco", "bbva", "santander", "banamex", "hsbc", "sat",
    "paquete", "correos", "estafeta", "dhl", "entrega", "pago", "wallet"
}

# Sufijos compuestos comunes para extraer el dominio registrable raíz
MULTI_PART_TLDS = {"com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx", "co.uk", "com.br"}

# Evita inundar Telegram si un navegador reintenta el mismo dominio varias veces seguidas
ALERT_COOLDOWN: dict[tuple[str, str], float] = {}
COOLDOWN_SECONDS = 300


def extract_root_domain(domain: str) -> str:
    """Obtiene el dominio registrable base (ej. 'login.estafa.xyz' -> 'estafa.xyz')."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])

    return last_two


def shannon_entropy(text: str) -> float:
    """Calcula la aleatoriedad del nombre para detectar dominios generados (DGA)."""
    if not text:
        return 0.0
    freq = {c: text.count(c) / len(text) for c in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def extract_client_ip(request: DNSRecord, socket_ip: str) -> str:
    """Extrae la IP real del cliente desde la extensión EDNS0 Subnet enviada por dnsmasq."""
    for rr in request.ar:
        if rr.rtype == QTYPE.OPT and hasattr(rr.rdata, "options"):
            for opt in rr.rdata.options:
                if opt.code == 8 and len(opt.data) >= 4:  # Código 8 = Client Subnet
                    family = int.from_bytes(opt.data[0:2], "big")
                    addr_bytes = opt.data[4:]
                    if family == 1:  # IPv4
                        padded = addr_bytes.ljust(4, b"\x00")[:4]
                        return socket.inet_ntop(socket.AF_INET, padded)
                    elif family == 2:  # IPv6
                        padded = addr_bytes.ljust(16, b"\x00")[:16]
                        return socket.inet_ntop(socket.AF_INET6, padded)
    return socket_ip


def check_rdap_age(root_domain: str) -> tuple[bool, str, str | None]:
    """Consulta RDAP para verificar la fecha de creación del dominio."""
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{root_domain}",
            timeout=3.0,
            headers={"Accept": "application/rdap+json"}
        )
        if resp.status_code != 200:
            return False, "Sin datos RDAP disponibles", None

        data = resp.json()
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                raw_date = event.get("eventDate")
                if raw_date:
                    created_dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                    age_days = (datetime.now(timezone.utc) - created_dt).days
                    date_str = created_dt.strftime("%Y-%m-%d")

                    if age_days < MIN_DOMAIN_AGE_DAYS:
                        return (
                            True,
                            f"Dominio recién creado ({age_days} días de antigüedad, creado el {date_str})",
                            date_str
                        )
                    return False, f"Antigüedad verificada ({age_days} días)", date_str

    except Exception as e:
        print(f"[Sentinela DNS] Aviso RDAP para {root_domain}: {e}")

    return False, "Permitido", None


def evaluate_domain(domain: str) -> tuple[bool, str]:
    """Evalúa caché local, heurísticas léxicas y antigüedad RDAP."""
    domain = domain.lower().strip(".")

    # Ignorar consultas internas de red local o infraestructura crítica
    if (
        not domain
        or "." not in domain
        or domain.endswith((".local", ".lan", ".arpa", ".internal"))
        or domain in {"localhost", "rdap.org"}
    ):
        return False, "Dominio local/infraestructura"

    root_domain = extract_root_domain(domain)

    # 1. Revisar caché SQLite (0 ms)
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT is_malicious, reason FROM domain_cache WHERE domain = ?",
            (root_domain,)
        )
        cached = cursor.fetchone()
        if cached:
            return bool(cached["is_malicious"]), cached["reason"]

    # 2. Análisis léxico y heurístico instantáneo
    labels = domain.split(".")
    tld = labels[-1]
    sld = root_domain.split(".")[0]

    is_malicious = False
    reason = "Seguro"
    creation_date = None

    if len(domain) > 65:
        is_malicious = True
        reason = "Subdominio anormalmente largo (posible DNS Tunneling)"
    elif tld in HIGH_RISK_TLDS and any(kw in domain for kw in SUSPICIOUS_KEYWORDS):
        is_malicious = True
        reason = f"Combinación de TLD de alto abuso (.{tld}) con palabra clave sensible"
    elif shannon_entropy(sld) > 3.9 and len(sld) >= 12:
        is_malicious = True
        reason = "Alta entropía léxica (posible dominio algorítmico DGA)"
    else:
        # 3. Verificación de dominio recién creado vía RDAP
        is_malicious, reason, creation_date = check_rdap_age(root_domain)

    # Guardar resultado en caché
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO domain_cache (domain, is_malicious, reason, creation_date)
            VALUES (?, ?, ?, ?)
        """, (root_domain, int(is_malicious), reason, creation_date))
        conn.commit()

    return is_malicious, reason


def notify_blocked_request(client_ip: str, domain: str, reason: str):
    """Identifica el dispositivo en SQLite y envía alerta a Telegram con anti-spam."""
    now = time.time()
    key = (client_ip, domain)
    if now - ALERT_COOLDOWN.get(key, 0) < COOLDOWN_SECONDS:
        return
    ALERT_COOLDOWN[key] = now

    device = database.get_device_by_ip(client_ip)
    if device:
        alias = device.get("alias")
        vendor = device.get("vendor") or "Desconocido"
        mac = device.get("mac_address") or "MAC desconocida"
        label = f"{alias} ({mac})" if (alias and alias != vendor) else f"{vendor} ({mac})"
    else:
        label = "Dispositivo no identificado"

    print(f"[Sentinela DNS] 🛑 BLOQUEADO: {domain} | Origen: {client_ip} [{label}] | {reason}")
    telegram_bot.send_dns_alert(label, client_ip, domain, reason)


def forward_to_upstream(raw_data: bytes) -> bytes | None:
    """Reenvía paquetes DNS legítimos a Cloudflare/Google."""
    for server in (UPSTREAM_DNS, FALLBACK_DNS):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2.5)
                sock.sendto(raw_data, server)
                response, _ = sock.recvfrom(4096)
                return response
        except Exception:
            continue
    return None


class DNSProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        raw_data, sock = self.request
        socket_ip = self.client_address[0]

        try:
            request = DNSRecord.parse(raw_data)
            qname = str(request.q.qname).rstrip(".")
            qtype = request.q.qtype
            client_ip = self.client_address[0]

            is_malicious, reason = evaluate_domain(qname)

            if is_malicious:
                threading.Thread(
                    target=notify_blocked_request,
                    args=(client_ip, qname, reason),
                    daemon=True
                ).start()

                # Construimos respuesta Sinkhole (0.0.0.0 / ::)
                reply = DNSRecord(
                    DNSHeader(id=request.header.id, qr=1, aa=1, ra=1),
                    q=request.q
                )
                if qtype == QTYPE.A:
                    reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
                elif qtype == QTYPE.AAAA:
                    reply.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))

                sock.sendto(reply.pack(), self.client_address)
                return

            # Si es seguro, reenviamos al DNS público
            upstream_response = forward_to_upstream(raw_data)
            if upstream_response:
                sock.sendto(upstream_response, self.client_address)

        except Exception as e:
            print(f"[Sentinela DNS] Error procesando paquete DNS: {e}")


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_dns_proxy():
    """Arranca el servidor proxy DNS en un hilo secundario."""
    try:
        server = ThreadedUDPServer((LISTEN_HOST, LISTEN_PORT), DNSProxyHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        print(f"[Sentinela DNS] Proxy de filtrado activo en {LISTEN_HOST}:{LISTEN_PORT}")
    except Exception as e:
        print(f"[Sentinela DNS] No se pudo iniciar el proxy DNS: {e}")
