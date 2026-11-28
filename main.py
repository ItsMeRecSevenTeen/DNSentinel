from fastapi import FastAPI, Request, status, BackgroundTasks, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel
from fastapi.responses import StreamingResponse
import telegram_bot
import dns_filter
import asyncio
import secrets
import database
import scanner
import qrcode
import io
import socket

app = FastAPI(title="Sentinela DNS")
templates = Jinja2Templates(directory="templates")

# Configuramos la seguridad para que no bloquee automáticamente si no hay credenciales
# Esto nos permite redirigir al /setup si el sistema aún no ha sido configurado.
security = HTTPBasic(auto_error=False)

class DHCPEvent(BaseModel):
    mac: str
    ip: str
    hostname: str | None = None
    fingerprint: str | None = None
    vendor_class: str | None = None

def get_current_admin(credentials: HTTPBasicCredentials = Depends(security)):
    """Verifica que el usuario y contraseña coincidan usando el pop-up del navegador."""
    if not database.is_setup_completed():
        return None # Dejamos pasar para que la ruta principal lo redirija a /setup
        
    if not credentials:
        # Lanza el pop-up en el navegador pidiendo el login
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Se requiere autenticación",
            headers={"WWW-Authenticate": "Basic"},
        )
        
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, password FROM settings LIMIT 1")
        row = cursor.fetchone()
        
    if row:
        # Usamos compare_digest para prevenir ataques de tiempo al comparar cadenas
        is_user_ok = secrets.compare_digest(credentials.username, row["username"])
        is_pass_ok = secrets.compare_digest(credentials.password, row["password"])
        if is_user_ok and is_pass_ok:
            return credentials.username
            
    # Si ingresa mal los datos, vuelve a pedir la contraseña
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Credenciales incorrectas",
        headers={"WWW-Authenticate": "Basic"},
    )

@app.on_event("startup")
async def startup():
    """Se ejecuta al iniciar Uvicorn. Crea y prepara las tablas SQLite."""
    database.init_db()
    dns_filter.start_dns_proxy()
    # Arrancamos el monitor pasivo en segundo plano
    asyncio.create_task(passive_monitor_loop())
    await telegram_bot.start_bot()

@app.on_event("shutdown")
async def shutdown():
    """Cerrar la conexión del bot con Telegram"""
    await telegram_bot.stop_bot()

async def passive_monitor_loop():
    """Bucle infinito que escanea la red de la MISTI automáticamente."""
    await asyncio.sleep(5)  # Damos 5 segundos para que Uvicorn arranque bien
    
    while True:
        print("\n[Sentinela Monitor] Ejecutando escaneo ARP de rutina...")
        loop = asyncio.get_running_loop()
        
        # Ejecutamos el escáner síncrono en un hilo secundario para no trabar FastAPI
        await loop.run_in_executor(None, scanner.sync_devices_to_db)
        
        # Pausa de 60 segundos antes del siguiente escaneo
        await asyncio.sleep(15)

@app.get("/", response_class=HTMLResponse)
async def index(request: Request, admin: str = Depends(get_current_admin)):
    """Dashboard principal. Protegido por la función get_current_admin."""
    if not database.is_setup_completed():
        return RedirectResponse(url="/setup", status_code=status.HTTP_303_SEE_OTHER)

    devices = database.get_all_devices()
    return templates.TemplateResponse(request=request, name="dashboard.html", context={"devices": devices})

@app.get("/setup", response_class=HTMLResponse)
async def setup_page(request: Request):
    """Página inicial para guardar credenciales y alias."""
    if database.is_setup_completed():
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    
    scanned_devices = scanner.sync_devices_to_db()
    return templates.TemplateResponse(request=request, name="setup.html", context={"devices": scanned_devices})

@app.post("/setup")
async def save_setup(request: Request):
    """Procesa el formulario del QuickSetup."""
    form_data = await request.form()
    
    database.save_quick_setup(
        username=form_data.get("username"),
        password=form_data.get("password"),
        telegram_token=form_data.get("telegram_token"),
        telegram_chat_id=form_data.get("telegram_chat_id")
    )

    with database.get_connection() as conn:
        cursor = conn.cursor()
        for key, value in form_data.items():
            if key.startswith("alias_"):
                mac_address = key.replace("alias_", "").replace("-", ":")
                alias = value.strip() if value and value.strip() else None
                if alias:
                    cursor.execute("UPDATE devices SET alias = ? WHERE mac_address = ?", (alias, mac_address))
        conn.commit()

    await telegram_bot.start_bot()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

@app	.get("/whoami", response_class=HTMLResponse)
async def whoami_page(request: Request):
    """Página pública para que un dispositivo se identifique a sí mismo."""
    client_ip = request.client.host
    
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE ip_address = ?", (client_ip,))
        device = cursor.fetchone()
        
    if not device:
        return HTMLResponse("<h1>Dispositivo no encontrado en Sentinela.</h1>", status_code=404)
        
    # CORRECCIÓN: Uso explícito de kwargs para compatibilidad con todas las versiones de FastAPI
    return templates.TemplateResponse(
        request=request, 
        name="whoami.html", 
        context={"device": dict(device), "success": False}
    )

@app.post("/whoami", response_class=HTMLResponse)
async def save_whoami(request: Request):
    """Guarda el alias enviado por el propio usuario desde su teléfono."""
    client_ip = request.client.host
    form_data = await request.form()
    new_alias = form_data.get("alias")
    
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE ip_address = ?", (client_ip,))
        device = cursor.fetchone()
        
        if device and new_alias:
            cursor.execute("UPDATE devices SET alias = ? WHERE ip_address = ?", (new_alias.strip(), client_ip))
            conn.commit()
            
            # Recargamos los datos para mostrar la información actualizada
            cursor.execute("SELECT * FROM devices WHERE ip_address = ?", (client_ip,))
            device = cursor.fetchone()
            
    return templates.TemplateResponse(
        request=request, 
        name="whoami.html", 
        context={"device": dict(device), "success": True}
    )

def get_server_ip():
    """Detecta la IP numérica real de la Raspberry Pi en la red."""
    try:
        # Creamos una conexión UDP simulada (no necesita internet)
        # para forzar al sistema operativo a revelar qué IP local está usando
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.100.254", 80)) 
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        # Si algo falla, usamos la IP estática que me comentaste como respaldo
        return "192.168.100.50"

@app.get("/api/qr")
async def get_qr_code(request: Request, admin: str = Depends(get_current_admin)):
    """Genera dinámicamente un QR asegurando el uso de la IP numérica."""
    port = request.url.port
    port_str = f":{port}" if port else ""
    
    # Obliga a usar la IP numérica en lugar de request.url.hostname
    real_ip = get_server_ip()
    url = f"http://{real_ip}{port_str}/whoami"
    
    # Configurar QR
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    
    # Generar la imagen
    img = qr.make_image(fill_color="#0f172a", back_color="#f8fafc")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    
    return StreamingResponse(buf, media_type="image/png")

@app.post("/api/dhcp-event")
async def handle_dhcp_event(event: DHCPEvent, background_tasks: BackgroundTasks):
    """Endpoint interno que recibe alertas de nuevos dispositivos de dnsmasq."""
    print(f"[Sentinela DHCP] Nueva IP asignada -> MAC: {event.mac}, IP: {event.ip}")
    
    if event.fingerprint:
        background_tasks.add_task(process_fingerbank_lookup, event.mac, event.ip, event.fingerprint)
        
    return {"status": "ok"}

def process_fingerbank_lookup(mac: str, ip: str, dhcp_fingerprint: str):
    """Consulta Fingerbank (OS) y Nmap (Fabricante) para guardar el dispositivo completo."""
    import fingerprint
    import scanner # Importamos el escáner para usar la base de Nmap
    
    # Obtener el Sistema Operativo (Capa DHCP)
    os_name = fingerprint.get_device_info_from_dhcp(dhcp_fingerprint)
    mac_upper = mac.upper()
    
    # Obtener el Fabricante OUI (Capa Enlace) usando la base de Nmap
    vendor_name = scanner.resolve_mac_vendor(mac_upper)
    
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO devices (mac_address, ip_address, dhcp_fingerprint, os_name, vendor)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(mac_address) DO UPDATE SET
                ip_address = excluded.ip_address,
                dhcp_fingerprint = excluded.dhcp_fingerprint,
                os_name = excluded.os_name,
                vendor = excluded.vendor,
                last_seen = CURRENT_TIMESTAMP;
        """, (mac_upper, ip, dhcp_fingerprint, os_name, vendor_name))
        conn.commit()
        
    print(f"[Sentinela] MAC {mac_upper} -> OS: {os_name} | Vendor: {vendor_name}")
