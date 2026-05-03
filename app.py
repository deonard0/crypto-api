from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import base64, os

app = Flask(__name__)
DATA_DIR = "/data"
AES_KEY_FILE = os.path.join(DATA_DIR, "aes.key")
RSA_KEY_FILE = os.path.join(DATA_DIR, "rsa.pem")

# Ensure data dir
os.makedirs(DATA_DIR, exist_ok=True)

def get_aes_key():
    if not os.path.exists(AES_KEY_FILE):
        key = get_random_bytes(16)
        with open(AES_KEY_FILE, "wb") as f:
            f.write(key)
    return open(AES_KEY_FILE, "rb").read()

def get_rsa_key():
    if not os.path.exists(RSA_KEY_FILE):
        key = RSA.generate(2048)
        with open(RSA_KEY_FILE, "wb") as f:
            f.write(key.export_key())
    return RSA.import_key(open(RSA_KEY_FILE).read())

@app.route("/encrypt", methods=["POST"])
def encrypt():
    data = request.json["data"].encode()
    key = get_aes_key()
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)

    return jsonify({
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(),
        "tag": base64.b64encode(tag).decode()
    })

@app.route("/decrypt", methods=["POST"])
def decrypt():
    key = get_aes_key()
    nonce = base64.b64decode(request.json["nonce"])
    ciphertext = base64.b64decode(request.json["ciphertext"])
    tag = base64.b64decode(request.json["tag"])

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    data = cipher.decrypt_and_verify(ciphertext, tag)

    return jsonify({"plaintext": data.decode()})

@app.route("/sign", methods=["POST"])
def sign():
    message = request.json["data"].encode()
    key = get_rsa_key()
    h = SHA256.new(message)
    signature = pkcs1_15.new(key).sign(h)

    return jsonify({
        "signature": base64.b64encode(signature).decode()
    })

@app.route("/verify", methods=["POST"])
def verify():
    message = request.json["data"].encode()
    signature = base64.b64decode(request.json["signature"])
    key = get_rsa_key().publickey()
    h = SHA256.new(message)

    try:
        pkcs1_15.new(key).verify(h, signature)
        return jsonify({"valid": True})
    except:
        return jsonify({"valid": False})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)