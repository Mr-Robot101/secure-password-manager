
import json
import os
import string
import random
import hashlib
import getpass
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
from datetime import datetime

# File to store encrypted passwords
DATA_FILE = "secure_passwords.enc"
SALT_FILE = "salt.bin"

def generate_salt():
    """Generate and save salt if it doesn't exist"""
    if not os.path.exists(SALT_FILE):
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        print("✅ New salt created for encryption.")
    else:
        with open(SALT_FILE, "rb") as f:
            salt = f.read()
    return salt

def get_fernet_key(master_password: str) -> bytes:
    """Derive encryption key from master password"""
    salt = generate_salt()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1000000,  # High iterations for security
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return key

def load_passwords(master_password: str) -> dict:
    """Load and decrypt passwords"""
    if not os.path.exists(DATA_FILE):
        return {"accounts": {}}

    try:
        with open(DATA_FILE, "rb") as f:
            encrypted_data = f.read()

        key = get_fernet_key(master_password)
        fernet = Fernet(key)
        decrypted = fernet.decrypt(encrypted_data)
        return json.loads(decrypted.decode())
    except Exception:
        print("❌ Wrong master password or corrupted file!")
        return None

def save_passwords(data: dict, master_password: str):
    """Encrypt and save passwords"""
    key = get_fernet_key(master_password)
    fernet = Fernet(key)
    encrypted = fernet.encrypt(json.dumps(data).encode())

    with open(DATA_FILE, "wb") as f:
        f.write(encrypted)
    print("✅ Passwords saved securely!")

def generate_password(length=16, uppercase=True, lowercase=True, numbers=True, symbols=True):
    """Generate a strong random password"""
    characters = ""
    if lowercase:
        characters += string.ascii_lowercase
    if uppercase:
        characters += string.ascii_uppercase
    if numbers:
        characters += string.digits
    if symbols:
        characters += "!@#$%^&*()_+-=[]{}|;:,.<>/?"

    if not characters:
        characters = string.ascii_letters + string.digits

    password = ''.join(random.choice(characters) for _ in range(length))
    return password

def main():
    print("=" * 60)
    print("🔐 Secure Interactive Password Manager 🔐")
    print("=" * 60)

    master_password = getpass.getpass("Enter your MASTER password: ")
    if not master_password:
        print("Master password cannot be empty!")
        return

    data = load_passwords(master_password)
    if data is None:
        return  # Wrong password

    while True:
        print("\n" + "=" * 50)
        print("1. Generate New Password")
        print("2. Save Password for Account")
        print("3. View All Saved Passwords")
        print("4. View Specific Account")
        print("5. Delete Account Password")
        print("6. Change Master Password (Re-encrypt)")
        print("7. Exit")
        print("=" * 50)

        choice = input("\nEnter your choice (1-7): ").strip()

        if choice == "1":
            print("\n--- Password Generator ---")
            try:
                length = int(input("Password length [default 16]: ") or "16")
            except:
                length = 16

            use_upper = input("Include uppercase? (y/n) [y]: ").lower() != "n"
            use_lower = input("Include lowercase? (y/n) [y]: ").lower() != "n"
            use_numbers = input("Include numbers? (y/n) [y]: ").lower() != "n"
            use_symbols = input("Include symbols? (y/n) [y]: ").lower() != "n"

            pwd = generate_password(length, use_upper, use_lower, use_numbers, use_symbols)
            print(f"\n🎉 Generated Password: {pwd}")
            print(f"   Length: {len(pwd)}")

            if input("\nSave this password? (y/n): ").lower() == "y":
                account = input("Account/Service name (e.g., instagram): ").strip()
                if account:
                    if "accounts" not in data:
                        data["accounts"] = {}
                    data["accounts"][account.lower()] = {
                        "password": pwd,
                        "created": datetime.now().isoformat(),
                        "last_used": datetime.now().isoformat()
                    }
                    save_passwords(data, master_password)

        elif choice == "2":
            account = input("\nAccount/Service name (e.g., instagram, gmail): ").strip()
            if not account:
                continue
            password = getpass.getpass("Enter password (or leave blank to generate): ")
            if not password:
                password = generate_password()
                print(f"Generated: {password}")

            if "accounts" not in data:
                data["accounts"] = {}

            data["accounts"][account.lower()] = {
                "password": password,
                "created": datetime.now().isoformat(),
                "last_used": datetime.now().isoformat()
            }
            save_passwords(data, master_password)

        elif choice == "3":
            if not data.get("accounts"):
                print("No passwords saved yet.")
                continue
            print("\n--- Saved Accounts ---")
            for acc in data["accounts"]:
                print(f"• {acc}")

        elif choice == "4":
            account = input("\nEnter account name: ").strip().lower()
            acc_data = data.get("accounts", {}).get(account)
            if acc_data:
                print(f"\nAccount: {account}")
                print(f"Password: {acc_data['password']}")
                print(f"Created: {acc_data.get('created', 'Unknown')}")
            else:
                print("Account not found.")

        elif choice == "5":
            account = input("\nEnter account name to delete: ").strip().lower()
            if account in data.get("accounts", {}):
                confirm = input(f"Delete {account}? (y/n): ").lower()
                if confirm == "y":
                    del data["accounts"][account]
                    save_passwords(data, master_password)
                    print("✅ Deleted.")
            else:
                print("Account not found.")

        elif choice == "6":
            new_master = getpass.getpass("\nEnter NEW master password: ")
            confirm = getpass.getpass("Confirm NEW master password: ")
            if new_master == confirm and new_master:
                save_passwords(data, new_master)
                print("✅ Master password changed and data re-encrypted!")
                master_password = new_master  # Update in memory
            else:
                print("❌ Passwords do not match.")

        elif choice == "7":
            print("👋 Goodbye! Your passwords are safely encrypted.")
            break

        else:
            print("Invalid choice. Please try again.")

if __name__ == "__main__":
    # Required package: pip install cryptography
    try:
        from cryptography.fernet import Fernet
        main()
    except ImportError:
        print("Please install the cryptography package first:")
        print("pip install cryptography")