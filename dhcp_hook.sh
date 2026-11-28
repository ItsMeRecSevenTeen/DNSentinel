#!/bin/bash

# =======================================================================
# Sentinela DNS - DHCP Hook Script
# Este script es ejecutado automáticamente por dnsmasq al asignar una IP.
# =======================================================================

# 1. Argumentos posicionales que dnsmasq envía por defecto
ACTION=$1     # Acción: "add" (nueva), "old" (renovada), "del" (liberada)
MAC=$2        # Dirección MAC del cliente
IP=$3         # IP asignada al cliente
HOSTNAME=$4   # Nombre del host reportado (puede venir vacío)

# 2. Solo procesamos cuando el dispositivo obtiene o renueva una IP
if [ "$ACTION" == "add" ] || [ "$ACTION" == "old" ]; then
    
    # 3. Enviamos los datos vía cURL a FastAPI (Puerto 8000).
    # Las variables $DNSMASQ_REQUESTED_OPTIONS (Opción 55) y $DNSMASQ_VENDOR_CLASS
    # son inyectadas directamente por el proceso padre (dnsmasq) al entorno de este script.
    
    curl -s -X POST http://127.0.0.1:8000/api/dhcp-event \
         -H "Content-Type: application/json" \
         -d '{
               "mac": "'"$MAC"'",
               "ip": "'"$IP"'",
               "hostname": "'"$HOSTNAME"'",
               "fingerprint": "'"$DNSMASQ_REQUESTED_OPTIONS"'",
               "vendor_class": "'"$DNSMASQ_VENDOR_CLASS"'"
             }' > /dev/null 2>&1 &
fi
