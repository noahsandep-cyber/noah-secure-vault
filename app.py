from flask import Flask, render_template, request, send_file, jsonify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os, io, base64, datetime

app = Flask(__name__)
LOG_PATH = "logs/actions.log"
os.makedirs("logs", exist_ok=True)

def log_action(action, filename):
    with open(LOG_PATH, "a") as f:
        f.write(f"{datetime.datetime.now()} | {action.upper()} | {filename}\n")

def derive_key(password: str, salt: bytes):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_data(data: bytes, password: str):
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    return b"ENCv1" + salt + iv + encryptor.tag + ciphertext

def decrypt_data(encrypted: bytes, password: str):
    if not encrypted.startswith(b"ENCv1"):
        raise ValueError("Invalid file format or corrupted data")
    salt = encrypted[5:21]
    iv = encrypted[21:33]
    tag = encrypted[33:49]
    ciphertext = encrypted[49:]
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    password = request.form['password']
    mode = request.form['mode']

    if mode == "text":
        text = request.form['text'].encode()
        encrypted = encrypt_data(text, password)
        log_action("encrypt_text", "Text")
        encoded = base64.b64encode(encrypted).decode()
        return jsonify({"result": encoded})

    file = request.files['file']
    data = file.read()
    encrypted = encrypt_data(data, password)
    log_action("encrypt_file", file.filename)
    return send_file(io.BytesIO(encrypted), download_name=f"{file.filename}.enc", as_attachment=True)

@app.route('/decrypt', methods=['POST'])
def decrypt():
    password = request.form['password']
    mode = request.form.get('mode', 'file')

    if mode == "text":
        try:
            encrypted_b64 = request.form['text']
            encrypted = base64.b64decode(encrypted_b64)
            decrypted = decrypt_data(encrypted, password).decode()
            log_action("decrypt_text", "Text")
            return jsonify({"result": decrypted})
        except Exception as e:
            return jsonify({"error": str(e)})

    try:
        file = request.files['file']
        data = file.read()
        decrypted = decrypt_data(data, password)
        log_action("decrypt_file", file.filename)
        return send_file(io.BytesIO(decrypted), download_name=file.filename.replace(".enc", ""), as_attachment=True)
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/logs')
def view_logs():
    with open(LOG_PATH, "r") as f:
        lines = f.readlines()[-20:]
    return "<br>".join(lines[::-1])

if __name__ == '__main__':
    app.run(debug=True)
