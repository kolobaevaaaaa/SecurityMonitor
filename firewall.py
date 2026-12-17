
import ctypes
import subprocess

from pathlib import Path
from ipaddress import ip_address


RULE_PREFIX = "SecurityMonitor_Block_"


def get_netsh_path():
    buffer = ctypes.create_unicode_buffer(32768)

    length = ctypes.windll.kernel32.GetSystemDirectoryW(
        buffer,
        len(buffer)
    )

    if length == 0 or length >= len(buffer):
        raise RuntimeError(
            "Не удалось определить системный каталог Windows"
        )

    path = Path(buffer.value) / "netsh.exe"

    if not path.is_file():
        raise FileNotFoundError(
            "Системный файл netsh.exe не найден"
        )

    return str(path)


def validate_ip(value):
    address = ip_address(value)

    if (
        address.version == 6
        and address.scope_id is not None
    ):
        raise ValueError(
            "IPv6 с идентификатором зоны запрещен"
        )

    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped

    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
    ):
        raise ValueError("Защищенный IP-адрес")

    return str(address)


def run_command(operation, value):
    ip = validate_ip(value)
    rule_name = RULE_PREFIX + ip

    commands = {
        "add": [
            "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
            "enable=yes",
            "profile=any"
        ],
        "delete": [
            "delete", "rule",
            f"name={rule_name}"
        ],
        "show": [
            "show", "rule",
            f"name={rule_name}"
        ]
    }

    if operation not in commands:
        raise ValueError(
            "Недопустимая операция брандмауэра"
        )

    result = subprocess.run(
        [
            get_netsh_path(),
            "advfirewall",
            "firewall"
        ] + commands[operation],
        capture_output=True,
        text=True,
        encoding="oem",
        errors="replace",
        timeout=30,
        shell=False
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stdout + result.stderr
        )

    return result.stdout


def block_ip(value):
    ip = validate_ip(value)

    run_command("add", ip)

    print("IP заблокирован:", ip)


def unblock_ip(value):
    ip = validate_ip(value)

    run_command("delete", ip)

    print("Правило удалено:", ip)


def show_rule(value):
    ip = validate_ip(value)

    print(run_command("show", ip))


if __name__ == "__main__":
    print("Модуль управления брандмауэром Windows")
    print("Системный путь:", get_netsh_path())
    print("Модуль успешно загружен.")
