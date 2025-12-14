import tkinter as tk
from tkinter import filedialog, messagebox
import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
import os
import base64

class HybridCryptoFileApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Perbandingan Performa Hybrid Cryptosystem pada File")
        self.root.geometry("700x600")
        
        self.label = tk.Label(root, text="Perbandingan Hybrid: AES+RSA vs AES+ECC untuk Enkripsi File", font=("Helvetica", 14))
        self.label.pack(pady=20)
        
        self.select_button = tk.Button(root, text="Pilih File untuk Diuji", command=self.select_file, width=30, height=2, bg="#4CAF50", fg="white")
        self.select_button.pack(pady=10)
        
        self.file_label = tk.Label(root, text="File belum dipilih", fg="gray", font=("Helvetica", 10))
        self.file_label.pack(pady=5)
        
        self.rsa_button = tk.Button(root, text="Enkripsi & Dekripsi dengan AES + RSA", command=self.process_rsa, state=tk.DISABLED, width=40, height=2, bg="#2196F3", fg="white")
        self.rsa_button.pack(pady=10)
        
        self.ecc_button = tk.Button(root, text="Enkripsi & Dekripsi dengan AES + ECC", command=self.process_ecc, state=tk.DISABLED, width=40, height=2, bg="#FF5722", fg="white")
        self.ecc_button.pack(pady=5)
        
        self.result_text = tk.Text(root, height=20, width=85, font=("Courier", 10))
        self.result_text.pack(pady=20, padx=20)
        
        self.selected_file = None
        
        # Generate keys sekali
        self.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rsa_public_key = self.rsa_private_key.public_key()
        
        self.ecc_private_key = ec.generate_private_key(ec.SECP384R1())
        self.ecc_public_key = self.ecc_private_key.public_key()
    
    def select_file(self):
        self.selected_file = filedialog.askopenfilename(
            title="Pilih File",
            filetypes=[("Semua File", "*.*"), ("Text", "*.txt"), ("Gambar", "*.png *.jpg *.jpeg"), ("Excel", "*.xlsx *.xls")]
        )
        if self.selected_file:
            size_kb = os.path.getsize(self.selected_file) / 1024
            self.file_label.config(text=f"File: {os.path.basename(self.selected_file)}  |  Ukuran: {size_kb:.2f} KB")
            self.rsa_button.config(state=tk.NORMAL)
            self.ecc_button.config(state=tk.NORMAL)
        else:
            self.file_label.config(text="File belum dipilih")
            self.rsa_button.config(state=tk.DISABLED)
            self.ecc_button.config(state=tk.DISABLED)
    
    def generate_aes_key(self):
        return Fernet.generate_key()
    
    def encrypt_file_aes(self, data, aes_key):
        fernet = Fernet(aes_key)
        return fernet.encrypt(data)
    
    def decrypt_file_aes(self, ciphertext, aes_key):
        fernet = Fernet(aes_key)
        return fernet.decrypt(ciphertext)
    
    def encrypt_key_rsa(self, aes_key):
        return self.rsa_public_key.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
    
    def decrypt_key_rsa(self, enc_key):
        return self.rsa_private_key.decrypt(
            enc_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
    
    def encrypt_key_ecc(self, aes_key):
        ephemeral_priv = ec.generate_private_key(ec.SECP384R1())
        ephemeral_pub = ephemeral_priv.public_key()
        
        shared = ephemeral_priv.exchange(ec.ECDH(), self.ecc_public_key)
        
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'file encryption').derive(shared)
        
        fernet = Fernet(base64.urlsafe_b64encode(derived))
        enc_aes = fernet.encrypt(aes_key)
        
        pub_bytes = ephemeral_pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pub_bytes + b'|||SEP|||' + enc_aes
    
    def decrypt_key_ecc(self, package):
        pub_bytes, enc_aes = package.split(b'|||SEP|||', 1)
        ephemeral_pub = serialization.load_der_public_key(pub_bytes)
        
        shared = self.ecc_private_key.exchange(ec.ECDH(), ephemeral_pub)
        
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'file encryption').derive(shared)
        
        fernet = Fernet(base64.urlsafe_b64encode(derived))
        return fernet.decrypt(enc_aes)
    
    def process_file(self, method):
        if not self.selected_file:
            messagebox.showerror("Error", "Pilih file dulu!")
            return
        
        with open(self.selected_file, 'rb') as f:
            data = f.read()
        
        file_size_kb = len(data) / 1024
        
        aes_key = self.generate_aes_key()
        
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, f"File       : {os.path.basename(self.selected_file)}\n")
        self.result_text.insert(tk.END, f"Ukuran     : {file_size_kb:.2f} KB ({len(data)} bytes)\n")
        self.result_text.insert(tk.END, f"Metode     : AES + {method}\n")
        self.result_text.insert(tk.END, "="*60 + "\n\n")
        
        # Enkripsi
        start = time.time()
        ciphertext = self.encrypt_file_aes(data, aes_key)
        if method == "RSA":
            enc_aes_key = self.encrypt_key_rsa(aes_key)
        else:
            enc_aes_key = self.encrypt_key_ecc(aes_key)
        enc_time = time.time() - start
        
        # Dekripsi
        start = time.time()
        if method == "RSA":
            dec_aes_key = self.decrypt_key_rsa(enc_aes_key)
        else:
            dec_aes_key = self.decrypt_key_ecc(enc_aes_key)
        decrypted_data = self.decrypt_file_aes(ciphertext, dec_aes_key)
        dec_time = time.time() - start
        
        success = decrypted_data == data
        
        self.result_text.insert(tk.END, f"Waktu Enkripsi   : {enc_time:.6f} detik\n")
        self.result_text.insert(tk.END, f"Waktu Dekripsi   : {dec_time:.6f} detik\n")
        self.result_text.insert(tk.END, f"Total Waktu      : {enc_time + dec_time:.6f} detik\n")
        self.result_text.insert(tk.END, f"Verifikasi       : {'BERHASIL (data sama)' if success else 'GAGAL'}\n\n")
    
    def process_rsa(self):
        self.process_file("RSA")
    
    def process_ecc(self):
        self.process_file("ECC")

if __name__ == "__main__":
    root = tk.Tk()
    app = HybridCryptoFileApp(root)
    root.mainloop()