"""Root-owned entry point for the dedicated OpenSSH ForceCommand account."""

import ipaddress
import os
import sys
from pathlib import Path

# ForceCommand runs Python in isolated mode. Use only its own installation tree.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cli import live, managed


def ssh_peer(environment):
    if environment.get("SSH_ORIGINAL_COMMAND"):
        raise live.ClientError("forbidden", "Подключитесь по SSH без команды для удалённого запуска")
    fields = environment.get("SSH_CONNECTION", "").split()
    if len(fields) == 4:
        try:
            peer = str(ipaddress.ip_address(fields[0]))
            ipaddress.ip_address(fields[2])
            if all(field.isascii() and field.isdecimal() and len(field) <= 5 and 1 <= int(field) <= 65535
                   for field in (fields[1], fields[3])):
                return peer
        except ValueError:
            pass
    raise live.ClientError("forbidden", "Требуется подключение через OpenSSH")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    compact = "--json" in argv
    parser = live.ArgumentParser(description="Служебная точка входа для SSH")
    parser.add_argument("--socket", required=True, metavar="PATH")
    parser.add_argument("--json", action="store_true", help="По одному ответу JSON на строку")
    try:
        args = parser.parse_args(argv)
        if sys.platform != "linux" or os.geteuid() == 0:
            raise live.ClientError("forbidden", "Требуется отдельная непривилегированная учётная запись Linux")
        peer = ssh_peer(os.environ)
        if sys.stdin.isatty():
            print("Логин: ", end="", file=sys.stderr, flush=True)
        line = sys.stdin.readline(67)
        login = line.rstrip("\r\n")
        if not line.endswith("\n") or not 1 <= len(login) <= 64:
            raise live.ClientError("invalid_arguments", "Требуется логин приложения отдельной строкой")
        return managed.run_shell(args.socket, login, args.json, peer_ip=peer)
    except live.ClientError as error:
        managed.print_error(error, compact)
        return 2 if error.code == "invalid_arguments" else 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
