"""Terminal user interface. No persistence or cryptography lives here."""

from getpass import getpass as getpass_module


def show_header(version: str) -> None:
    print("\n" + "┌" + "─" * 48 + "┐")
    print("│" + "PYTHON PASSWORD MANAGER".center(48) + "│")
    print("│" + f"Version {version}".center(48) + "│")
    print("└" + "─" * 48 + "┘")


def show_menu() -> None:
    print(
        """
  1. Add new password
  2. Show all passwords
  3. Search password
  4. View password
  5. Update password
  6. Delete password
  7. Generate password

  0. Lock and exit
"""
    )


def section(title: str) -> None:
    print(f"\n{title}\n{'-' * len(title)}")


def prompt_required(label: str) -> str:
    while True:
        value = input(f"{label}: ").strip()
        if value and not any(char in value for char in "\t\r\n"):
            return value
        print("Please enter a value without tabs or line breaks.")


def prompt_optional(label: str, current: str = "") -> str:
    value = input(f"{label} [{current}]: ").strip()
    result = value if value else current
    if any(char in result for char in "\t\r\n"):
        raise ValueError("Tabs and line breaks are not supported.")
    return result


def getpass(prompt: str = "Password: ") -> str:
    """Read a secret without echoing it to the terminal."""
    return getpass_module(prompt)


def prompt_master_password() -> str:
    return getpass_module("Master password: ")


def prompt_new_master_password(minimum_length: int) -> str:
    while True:
        first = getpass(f"Create master password (minimum {minimum_length} characters): ")
        if len(first) < minimum_length:
            print(f"Use at least {minimum_length} characters.")
            continue
        second = getpass("Confirm master password: ")
        if first == second:
            return first
        print("Passwords do not match.")


def pause() -> None:
    input("\nPress Enter to continue...")


def print_entries(entries: list) -> None:
    if not entries:
        print("No entries found.")
        return
    print(f"{'ID':<5} {'SERVICE':<24} {'USERNAME':<28} URL")
    print("-" * 90)
    for entry in entries:
        print(
            f"{entry['id']:<5} {entry['service'][:24]:<24} "
            f"{entry['username'][:28]:<28} {entry['url']}"
        )


def confirm(prompt: str) -> bool:
    return input(f"{prompt} [y/N]: ").strip().lower() in {"y", "yes"}
