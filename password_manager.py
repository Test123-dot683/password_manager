import json
import base64
import os
import secrets
import string
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

DATA_FILE = "passwords.dat"
SALT_FILE = "salt.bin"

# --- Encryption Functions ---
def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def load_salt() -> bytes:
    if not os.path.exists(SALT_FILE):
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
    else:
        with open(SALT_FILE, "rb") as f:
            salt = f.read()
    return salt

def encrypt_data(data: dict, fernet: Fernet):
    with open(DATA_FILE, "wb") as f:
        f.write(fernet.encrypt(json.dumps(data).encode()))

def decrypt_data(fernet: Fernet) -> dict:
    if not os.path.exists(DATA_FILE):
        return {}
    try:
        with open(DATA_FILE, "rb") as f:
            encrypted = f.read()
        return json.loads(fernet.decrypt(encrypted).decode())
    except Exception:
        messagebox.showerror("Error", "Wrong master password or corrupted file.")
        exit()

def generate_password(length=16):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(chars) for _ in range(length))

# --- GUI ---
class PasswordManagerApp:
    def __init__(self, master, fernet):
        self.master = master
        self.fernet = fernet
        self.data = decrypt_data(fernet)
        self.master.title("🔐 Password Manager")
        self.master.geometry("500x400")

        self.tree = ttk.Treeview(master, columns=("Username", "Password"), show="headings")
        self.tree.heading("Username", text="Username")
        self.tree.heading("Password", text="Password")
        self.tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        btn_frame = tk.Frame(master)
        btn_frame.pack(pady=5)

        tk.Button(btn_frame, text="Add Password", command=self.add_password).grid(row=0, column=0, padx=5)
        tk.Button(btn_frame, text="Generate Password", command=self.show_generated_password).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Refresh", command=self.refresh_table).grid(row=0, column=2, padx=5)

        self.refresh_table()

    def add_password(self):
        site = simpledialog.askstring("Site", "Enter site name:")
        username = simpledialog.askstring("Username", "Enter username:")
        password = simpledialog.askstring("Password", "Enter password (leave blank to generate):")

        if not site or not username:
            messagebox.showwarning("Warning", "Site and username required!")
            return

        if not password:
            password = generate_password()
            messagebox.showinfo("Generated", f"Generated Password: {password}")

        self.data[site] = {"username": username, "password": password}
        encrypt_data(self.data, self.fernet)
        self.refresh_table()
        messagebox.showinfo("Saved", f"Password saved for {site}!")

    def refresh_table(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        for site, creds in self.data.items():
            self.tree.insert("", "end", values=(creds["username"], creds["password"]), text=site)

    def show_generated_password(self):
        pwd = generate_password()
        messagebox.showinfo("Generated Password", pwd)

def main():
    master_password = simpledialog.askstring("Master Password", "Enter Master Password:", show="*")
    if not master_password:
        messagebox.showwarning("Warning", "Master password is required!")
        return

    salt = load_salt()
    key = derive_key(master_password, salt)
    fernet = Fernet(key)

    root = tk.Tk()
    PasswordManagerApp(root, fernet)
    root.mainloop()

if __name__ == "__main__":
    main()
