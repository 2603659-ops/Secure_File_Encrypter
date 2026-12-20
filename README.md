# SecureFileWeb (Final Edition — Flask + SQLite)

A full-stack defensive file encryption and decryption web app built with **Flask**, **SQLite**, **AES-256-GCM**, and **Scrypt**. No virtual environment (`.venv`) or Git is required.

## Key Features
- **Preserves Original File Extensions:** Encrypts any file while keeping its exact datatype/extension (e.g., `photo.jpg` → `photo_encrypted.jpg`, `report.pdf` → `report_encrypted.pdf`, `notes.txt` → `notes_encrypted.txt`). Decrypting automatically restores the original name and also supports legacy `.sfile` files.
- **2-Step Login with Security Question:** Every account saves a Security Question and Scrypt-hashed Answer during setup/registration. On login, users enter their username + password, then verify their Security Question answer.
- **Forgot Password (100% Offline):** Click **Forgot Password?** on the login page to reset your password using your saved Security Question—no email server needed.
- **Change Password & Update Security Question:** Built-in **Account Settings** tab for every logged-in user.
- **Admin-Only Activity Log & Manage Users:** Administrators automatically unlock the **Activity Log** (with CSV export & Clear Log) and **Manage Users** tab (create users, rename usernames, reset passwords, delete users right in the browser).

## How to Run on Windows
1. Extract `SecureFileWeb.zip` and open the `SecureFileWeb` folder.
2. If you haven't already installed the two packages, run once in Command Prompt / PowerShell:
   ```bat
   python -m pip install flask cryptography
   ```
   *(Or use `py -m pip install flask cryptography`.)*
3. Double-click **`run_app.bat`** (or run `python app.py` directly in VS Code / Command Prompt).
4. Your browser opens **`http://127.0.0.1:5000`**. All accounts and logs persist permanently in `instance/securefile.db`.
