import requests
import database
import telegram_bot

# IMPORTANTE: Reemplaza este string con la API Key real que obtuvieron en fingerbank.org
FINGERBANK_API_KEY = "288f68cf967f1cf6fa51e29df57b133cac753cae"
FINGERBANK_URL = "https://api.fingerbank.org/api/v2/combinations/interrogate"

def get_device_info_from_dhcp(dhcp_fingerprint: str) -> str:
    """
    Identifica el Sistema Operativo analizando la huella DHCP.
    Utiliza caché local en SQLite para no agotar el límite de peticiones de la API.
    """
    if not dhcp_fingerprint:
        return "Desconocido"

    # 1. Buscar primero en la memoria local (Caché SQLite)
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT device_name FROM dhcp_cache WHERE fingerprint = ?", (dhcp_fingerprint,))
        row = cursor.fetchone()
        
        if row:
            print(f"[Sentinela Fingerbank] Hit en Caché local: {row['device_name']}")
            return row["device_name"]

    # 2. Si es una huella nueva, consultar la API web
    print(f"[Sentinela Fingerbank] Consultando API externa para: {dhcp_fingerprint}")
    try:
        url = f"{FINGERBANK_URL}?key={FINGERBANK_API_KEY}"
        payload = {"dhcp_fingerprint": dhcp_fingerprint}
        headers = {"Content-Type": "application/json"}
        
        # timeout=5 evita que tu código se congele si la red se cae
        response = requests.post(url, json=payload, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            device_name = data.get("device_name", "Desconocido")
            
            # 3. Guardar el resultado en SQLite para la próxima vez
            with database.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT OR REPLACE INTO dhcp_cache (fingerprint, device_name)
                    VALUES (?, ?)
                """, (dhcp_fingerprint, device_name))
                conn.commit()
                
            return device_name
        else:
            print(f"[Sentinela Fingerbank] Error API HTTP {response.status_code}: {response.text}")
            
    except requests.exceptions.RequestException as e:
        print(f"[Sentinela Fingerbank] Error de red al contactar Fingerbank: {e}")
    except Exception as e:
        print(f"[Sentinela Fingerbank] Excepción interna: {e}")

    return "Desconocido"
