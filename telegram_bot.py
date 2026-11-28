import asyncio
import html
from telegram import Update, Bot
from telegram.ext import Application, CommandHandler, ContextTypes
import database

# Variable global para mantener viva la instancia del bot junto con Uvicorn
bot_app: Application | None = None


def _get_telegram_config() -> tuple[str | None, str | None]:
    """Obtiene el token y el chat_id autorizados desde SQLite."""
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT telegram_token, telegram_chat_id FROM settings LIMIT 1")
        row = cursor.fetchone()

    if not row or not row["telegram_token"] or not row["telegram_chat_id"]:
        return None, None

    return row["telegram_token"].strip(), str(row["telegram_chat_id"]).strip()


async def _is_authorized(update: Update) -> bool:
    """Verifica que el mensaje provenga únicamente del Chat ID configurado."""
    _, allowed_chat_id = _get_telegram_config()
    if not allowed_chat_id or not update.effective_chat:
        return False

    if str(update.effective_chat.id) != allowed_chat_id:
        await update.message.reply_text("⛔ Acceso denegado. No estás autorizado para consultar este nodo.")
        return False

    return True


# --- COMANDOS DEL BOT ---

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _is_authorized(update):
        return

    texto = (
        "🛡️ <b>Sentinela DNS en línea</b>\n\n"
        "Comandos disponibles:\n"
        "• /status — Estado del monitor y red activa\n"
        "• /list — Dispositivos detectados en la red\n"
        "• /scan — Forzar un barrido ARP inmediato\n"
        "• /ayuda — Mostrar este menú"
    )
    await update.message.reply_text(texto, parse_mode="HTML")


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _is_authorized(update):
        return

    import scanner  # Importación local para evitar importación circular

    devices = database.get_all_devices()
    cidr = scanner.get_local_cidr()

    texto = (
        "📊 <b>Estado de Sentinela DNS</b>\n\n"
        "• <b>Modo:</b> Monitor Pasivo (ARP)\n"
        f"• <b>Subred vigilada:</b> <code>{html.escape(cidr)}</code>\n"
        f"• <b>Equipos registrados:</b> {len(devices)}\n"
        "• <b>Intervalo de escaneo:</b> 10 segundos"
    )
    await update.message.reply_text(texto, parse_mode="HTML")


async def cmd_list(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _is_authorized(update):
        return

    devices = database.get_all_devices()
    if not devices:
        await update.message.reply_text("📭 No hay dispositivos registrados todavía.")
        return

    lineas = [f"📋 <b>Dispositivos registrados ({len(devices)}):</b>\n"]

    # Limitamos a los 30 más recientes para no rebasar el límite de 4096 caracteres de Telegram
    for dev in devices[:30]:
        ip = html.escape(dev.get("ip_address") or "Sin IP")
        mac = html.escape(dev.get("mac_address") or "Sin MAC")
        vendor = html.escape(dev.get("vendor") or "Desconocido")
        alias = html.escape(dev.get("alias") or "")
        os_name = dev.get("os_name")

        nombre = alias if (alias and alias != vendor) else vendor
        os_tag = f" | ⚙️ {html.escape(os_name)}" if os_name else ""

        lineas.append(f"• <b>{nombre}</b>\n   <code>{ip}</code> — <code>{mac}</code>{os_tag}")

    if len(devices) > 30:
        lineas.append(f"\n<i>...y {len(devices) - 30} dispositivos más en el Dashboard.</i>")

    await update.message.reply_text("\n".join(lineas), parse_mode="HTML")


async def cmd_scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _is_authorized(update):
        return

    import scanner  # Importación local para evitar importación circular

    msg = await update.message.reply_text("🔍 Ejecutando barrido ARP bajo demanda...")
    loop = asyncio.get_running_loop()
    discovered = await loop.run_in_executor(None, scanner.sync_devices_to_db)

    await msg.edit_text(f"✅ Escaneo completado. Se encontraron <b>{len(discovered)}</b> equipos activos en este momento.", parse_mode="HTML")


# --- CICLO DE VIDA JUNTO A FASTAPI ---

async def start_bot() -> None:
    """Inicializa y arranca el polling en segundo plano sin bloquear FastAPI."""
    global bot_app

    token, chat_id = _get_telegram_config()
    if not token or not chat_id:
        print("[Sentinela Telegram] Bot en espera: falta configurar Token o Chat ID en /setup.")
        return

    # Si ya estaba corriendo (ej. al guardar /setup), se reinicia limpiamente
    if bot_app is not None:
        await stop_bot()

    bot_app = Application.builder().token(token).build()
    bot_app.add_handler(CommandHandler("start", cmd_start))
    bot_app.add_handler(CommandHandler("ayuda", cmd_start))
    bot_app.add_handler(CommandHandler("help", cmd_start))
    bot_app.add_handler(CommandHandler("status", cmd_status))
    bot_app.add_handler(CommandHandler("list", cmd_list))
    bot_app.add_handler(CommandHandler("scan", cmd_scan))

    await bot_app.initialize()
    await bot_app.start()
    await bot_app.updater.start_polling(drop_pending_updates=True)
    print("[Sentinela Telegram] Escucha de comandos activa (/status, /list, /scan).")


async def stop_bot() -> None:
    """Detiene el bot limpiamente al apagar Uvicorn."""
    global bot_app
    if bot_app is not None:
        await bot_app.updater.stop()
        await bot_app.stop()
        await bot_app.shutdown()
        bot_app = None


# --- ALERTAS AUTOMÁTICAS UNIDIRECCIONALES ---

async def _send_alert_async(mac: str, ip: str, vendor: str, os_name: str = "Desconocido"):
    token, chat_id = _get_telegram_config()
    if not token or not chat_id:
        return

    bot = Bot(token=token)
    mensaje = (
        "🚨 <b>Alerta DNSentinel</b> 🚨\n\n"
        "Se ha detectado un nuevo dispositivo en la red:\n"
        f"🖥 <b>IP:</b> <code>{html.escape(ip)}</code>\n"
        f"🏷 <b>MAC:</b> <code>{html.escape(mac)}</code>\n"
        f"🏢 <b>Fabricante:</b> {html.escape(vendor)}\n"
        f"⚙️ <b>Sistema:</b> {html.escape(os_name)}"
    )

    try:
        await bot.send_message(chat_id=chat_id, text=mensaje, parse_mode="HTML")
        print(f"[Sentinela Telegram] Alerta enviada con éxito para la MAC {mac}")
    except Exception as e:
        print(f"[Sentinela Telegram] Error al enviar alerta: {e}")


def send_alert(mac: str, ip: str, vendor: str, os_name: str = "Desconocido"):
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            loop.create_task(_send_alert_async(mac, ip, vendor, os_name))
        else:
            loop.run_until_complete(_send_alert_async(mac, ip, vendor, os_name))
    except RuntimeError:
        asyncio.run(_send_alert_async(mac, ip, vendor, os_name))

async def _send_dns_alert_async(device_label: str, ip: str, domain: str, reason: str):
    token, chat_id = _get_telegram_config()
    if not token or not chat_id:
        return

    bot = Bot(token=token)
    mensaje = (
        "🛑 <b>Dominio Bloqueado (Sinkhole)</b> 🛑\n\n"
        f"📱 <b>Dispositivo:</b> {html.escape(device_label)}\n"
        f"🖥 <b>IP Origen:</b> <code>{html.escape(ip)}</code>\n"
        f"🌐 <b>Dominio:</b> <code>{html.escape(domain)}</code>\n"
        f"⚠️ <b>Motivo:</b> {html.escape(reason)}"
    )

    try:
        await bot.send_message(chat_id=chat_id, text=mensaje, parse_mode="HTML")
    except Exception as e:
        print(f"[Sentinela DNS] Error al enviar alerta a Telegram: {e}")


def send_dns_alert(device_label: str, ip: str, domain: str, reason: str):
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            loop.create_task(_send_dns_alert_async(device_label, ip, domain, reason))
        else:
            loop.run_until_complete(_send_dns_alert_async(device_label, ip, domain, reason))
    except RuntimeError:
        asyncio.run(_send_dns_alert_async(device_label, ip, domain, reason))
