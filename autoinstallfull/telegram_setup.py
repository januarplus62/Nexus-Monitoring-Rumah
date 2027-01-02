"""Helper for autoinstallfull/install.sh: check and store the Telegram bot. Run as the NEXUS user, in the NEXUS folder.

    configured             exit 0 when a token and a chat id are already stored and the channel is enabled
    verify                 token on stdin -> bot username (getMe)
    chats                  token on stdin -> newest chat that wrote to the bot: "<chat id>\t<name>"
    save CHAT_ID 0|1       token on stdin: send a test message, then store everything (1 = also enable bot commands)

The token is only read from stdin, never from arguments, and is stored encrypted by the NEXUS SecretStore.
"""
import asyncio
import sys

sys.path.insert(0, "")

from config import load_settings  # noqa: E402
from database.database import Database  # noqa: E402
from database.models import SettingsRepo  # noqa: E402
from notifications import telegram_bot  # noqa: E402
from notifications.channels import SECRET_NAMES, ChannelError, TelegramChannel, valid_telegram_token  # noqa: E402
from notifications.notification_manager import NotificationManager  # noqa: E402
from security.audit import AuditLog  # noqa: E402
from security.secrets import Cipher, SecretStore, load_or_create_master_key  # noqa: E402


def manager() -> NotificationManager:
    settings = load_settings()
    db = Database(settings.db_path)
    return NotificationManager(db, SecretStore(db, Cipher(load_or_create_master_key(settings.data_dir))))


def configured() -> bool:
    nm = manager()
    telegram = nm.settings()["channels"]["telegram"]
    return bool(telegram["enabled"] and telegram["chat_id"] and SECRET_NAMES["telegram"] in nm.secrets.names())


def save(token: str, chat_id: str, commands: bool) -> None:
    asyncio.run(TelegramChannel(token, chat_id).send("✅ NEXUS terhubung. Notifikasi akan dikirim ke chat ini."))
    nm = manager()
    nm.secrets.set(SECRET_NAMES["telegram"], token)
    nm.update_settings({"channels": {"telegram": {"enabled": True, "chat_id": chat_id}}})
    repo = SettingsRepo(nm.db)
    current = repo.get(telegram_bot.SETTINGS_KEY) or {}
    repo.set(telegram_bot.SETTINGS_KEY, telegram_bot.validate_settings({"enabled": commands}, current))
    AuditLog(nm.db).record("notifications.telegram_token", detail={"verified": True, "commands": commands,
                           "via": "autoinstallfull"}, username="cli")


def main(argv: list[str]) -> int:
    if argv == ["configured"]:
        return 0 if configured() else 1
    token = sys.stdin.readline().strip()
    if not valid_telegram_token(token):
        print("  bentuk token salah; seharusnya angka:huruf-acak dari @BotFather", file=sys.stderr)
        return 1
    try:
        if argv == ["verify"]:
            print(asyncio.run(TelegramChannel(token, "0").verify()))
        elif argv == ["chats"]:
            for chat in asyncio.run(TelegramChannel(token, "0").recent_chats())[:1]:
                label = " ".join(x for x in (chat["name"], chat["username"]) if x) or chat["type"]
                print(chat["chat_id"], "".join(c for c in label if c.isprintable()), sep="\t")
        elif len(argv) == 3 and argv[0] == "save" and argv[2] in ("0", "1"):
            save(token, argv[1], argv[2] == "1")
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (ChannelError, ValueError) as exc:
        print(f"  Telegram: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
