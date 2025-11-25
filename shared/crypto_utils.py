from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad
import base64
import os


class CryptoUtils:
    
    AES_KEY_SIZE = 32
    AES_BLOCK_SIZE = 16
    RSA_KEY_SIZE = 2048
    
    @staticmethod
    def generate_aes_key():
        return get_random_bytes(CryptoUtils.AES_KEY_SIZE)
    
    @staticmethod
    def encrypt_file_aes(file_data, aes_key):
        iv = get_random_bytes(CryptoUtils.AES_BLOCK_SIZE)
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        padded_data = pad(file_data, CryptoUtils.AES_BLOCK_SIZE)
        ciphertext = cipher.encrypt(padded_data)
        
        return {
            'ciphertext': ciphertext,
            'iv': iv
        }
    
    @staticmethod
    def decrypt_file_aes(ciphertext, aes_key, iv):
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        padded_data = cipher.decrypt(ciphertext)
        file_data = unpad(padded_data, CryptoUtils.AES_BLOCK_SIZE)
        
        return file_data
    
    @staticmethod
    def generate_rsa_keypair():
        key = RSA.generate(CryptoUtils.RSA_KEY_SIZE)
        private_key = key.export_key()
        public_key = key.publickey().export_key()
        
        return private_key, public_key
    
    @staticmethod
    def encrypt_aes_key_rsa(aes_key, public_key_pem):
        public_key = RSA.import_key(public_key_pem)
        cipher = PKCS1_OAEP.new(public_key)
        encrypted_key = cipher.encrypt(aes_key)
        
        return encrypted_key
    
    @staticmethod
    def decrypt_aes_key_rsa(encrypted_aes_key, private_key_pem):
        private_key = RSA.import_key(private_key_pem)
        cipher = PKCS1_OAEP.new(private_key)
        aes_key = cipher.decrypt(encrypted_aes_key)
        
        return aes_key
    
    @staticmethod
    def compute_file_hash(file_data):
        hash_obj = SHA256.new(file_data)
        return hash_obj.hexdigest()
    
    @staticmethod
    def verify_file_integrity(file_data, stored_hash):
        current_hash = CryptoUtils.compute_file_hash(file_data)
        return current_hash == stored_hash
    
    @staticmethod
    def save_key_to_file(key_data, filepath):
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'wb') as f:
            f.write(key_data)
    
    @staticmethod
    def load_key_from_file(filepath):
        with open(filepath, 'rb') as f:
            return f.read()
    
    @staticmethod
    def encode_base64(data):
        return base64.b64encode(data).decode('utf-8')
    
    @staticmethod
    def decode_base64(data_str):
        return base64.b64decode(data_str.encode('utf-8'))