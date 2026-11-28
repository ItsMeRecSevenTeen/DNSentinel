import subprocess
import ipaddress
import os
import database
import telegram_bot
from scapy.all import ARP, Ether, srp

# Posibles rutas donde buscar la base OUI de Nmap
NMAP_PREFIX_PATHS = [
    os.path.join(os.path.dirname(__file__), "nmap-mac-prefixes.txt"), # <- Prioridad 1: Archivo local del proyecto
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes"
]
# Caché global en memoria
MAC_CACHE = {}

def load_nmap_mac_prefixes():
    """Carga la base de datos oficial de Nmap en memoria para búsquedas instantáneas."""
    global MAC_CACHE
    if MAC_CACHE:
        return

    target_path = None
    for path in NMAP_PREFIX_PATHS:
        if os.path.exists(path):
            target_path = path
            break

    if not target_path:
        print("[Sentinela scanner] ⚠️ ALERTA: No se encontró nmap-mac-prefixes. Revisa si nmap está instalado.")
        return

    try:
        loaded_count = 0
        with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    # Limpiamos el prefijo dejando solo hex en mayúsculas
                    prefix = parts[0].replace(":", "").replace("-", "").replace(".", "").upper()
                    MAC_CACHE[prefix] = parts[1].strip()
                    loaded_count += 1
        print(f"[Sentinela scanner] Base de Nmap cargada exitosamente: {loaded_count} fabricantes.")
    except Exception as e:
        print(f"[Sentinela scanner] Error al leer la base OUI de Nmap: {e}")

def resolve_mac_vendor(mac: str) -> str:
    """Resuelve la marca probando prefijos de 8, 7 y 6 caracteres en la base de Nmap."""
    load_nmap_mac_prefixes()

    mac_hex = mac.upper().replace(":", "").replace("-", "").replace(".", "")

    # 1. Probar en orden: 8 dígitos, 7 dígitos y 6 dígitos (OUI)
    for length in (8, 7, 6):
        prefix = mac_hex[:length]
        if prefix in MAC_CACHE:
            return MAC_CACHE[prefix]

    # 2. Si no coincide con ningún fabricante, evaluar si es una MAC privada/aleatoria (Bit LAA)
    try:
        first_byte = int(mac_hex[:2], 16)
        if first_byte & 2:
            return "Dispositivo con MAC Privada / Aleatoria"
    except Exception:
        pass

    return "Genérico / Desconocido"

def get_local_cidr() -> str:
    """Detecta dinámicamente la subred CIDR de la interfaz de red activa."""
    try:
        default_route = subprocess.check_output(
            "ip route show default", 
            shell=True
        ).decode('utf-8').strip()

        if "dev" in default_route:
            parts = default_route.split()
            dev_idx = parts.index("dev") + 1
            active_interface = parts[dev_idx]

            link_route = subprocess.check_output(
                f"ip route show dev {active_interface} scope link", 
                shell=True
            ).decode('utf-8').strip()

            if link_route:
                cidr = link_route.split()[0]
                ipaddress.ip_network(cidr, strict=False)
                return cidr
    except Exception as e:
        print(f"[Sentinela scanner] No se pudo auto-detectar subred: {e}")

    return "192.168.100.0/24"

def scan_network_arp(ip_range: str = None) -> list[dict]:
    """Escanea la subred local mediante peticiones ARP Broadcast usando Scapy."""
    if not ip_range:
        ip_range = get_local_cidr()

    print(f"[Sentinela scanner] Escaneando subred ARP: {ip_range}")

    ether_layer = Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_layer = ARP(pdst=ip_range)
    packet = ether_layer / arp_layer

    answered_packets, _ = srp(packet, timeout=2, verbose=0)

    devices = []
    for sent_pkt, received_pkt in answered_packets:
        ip = received_pkt.psrc
        mac = received_pkt.hwsrc.upper()
        vendor = resolve_mac_vendor(mac)

        devices.append({
            "ip": ip,
            "mac": mac,
            "vendor": vendor
        })

    return devices

def sync_devices_to_db(ip_range: str = None) -> list[dict]:
    """Escanea la red y sincroniza los dispositivos, alertando si hay nuevos."""
    discovered = scan_network_arp(ip_range)

    with database.get_connection() as conn:
        cursor = conn.cursor()
        for dev in discovered:
            # Revisamos si la MAC ya existía antes de hacer el Upsert
            cursor.execute("SELECT 1 FROM devices WHERE mac_address = ?", (dev["mac"],))
            is_new = cursor.fetchone() is None
            
            cursor.execute("""
                INSERT INTO devices (mac_address, ip_address, vendor, alias)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(mac_address) DO UPDATE SET
                    ip_address = excluded.ip_address,
                    vendor = excluded.vendor,
                    last_seen = CURRENT_TIMESTAMP;
            """, (dev["mac"], dev["ip"], dev["vendor"], dev["vendor"]))
            
            # Si es nuevo, disparamos el bot
            if is_new:
                telegram_bot.send_alert(dev["mac"], dev["ip"], dev["vendor"])
                
        conn.commit()

    return discovered
