# telegram_listener.py
import telegram_bot
import logging
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes
import database

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    print(f"[Telegram Listener] /start recibido de chat {update.effective_chat.id}")
    await update.message.reply_text("Hola, soy el bot de monitoreo.")


async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    print(f"[Telegram Listener] /status recibido de chat {update.effective_chat.id}")
    
    # Ejemplo de consulta simple a DB para obtener estado si es necesario
    try:
        with database.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status FROM settings LIMIT 1")
            row = cursor.fetchone()
            status_text = row["status"] if row and "status" in row else "OK / Online"
    except Exception as e:
        status_text = f"Error al consultar BD: {e}"

    await update.message.reply_text(f" Estado del sistema: {status_text}")


async def show_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    print(f"[Telegram Listener] /show recibido de chat {update.effective_chat.id}")
    
    # Puedes procesar argumentos si el usuario envía /show <id>
    args = context.args
    if args:
        param = args[0]
        msg = f"Mostrando detalles del recurso: {param}"
    else:
        msg = "Mostrando información general del sistema."

    await update.message.reply_text(msg)


async def post_init(app: Application):
    # Borra cualquier webhook que bloquee el polling
    await app.bot.delete_webhook(drop_pending_updates=True)
    me = await app.bot.get_me()
    print(f"[Telegram Listener] Conectado como @{me.username}")


def main():
    with database.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT telegram_token FROM settings LIMIT 1")
        row = cursor.fetchone()

    if not row or not row["telegram_token"]:
        print("[Telegram Listener] No hay token configurado.")
        return

    app = Application.builder().token(row["telegram_token"]).post_init(post_init).build()

    # Registrar los Handlers
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("status", status_command))
    app.add_handler(CommandHandler("show", show_command))

    print("[Telegram Listener] Escuchando mensajes...")
    app.run_polling()


if __name__ == "__main__":
    main()
