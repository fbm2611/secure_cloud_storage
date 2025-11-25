import requests
import os
import sys
import uuid
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.crypto_utils import CryptoUtils


class SecureCloudClient:
    
    def __init__(self, server_url="http://127.0.0.1:5000", username=None):
        self.server_url = server_url
        self.username = username
        self.private_key = None
        self.public_key = None
        
        self.client_dir = os.path.dirname(os.path.abspath(__file__))
        self.keys_dir = os.path.join(self.client_dir, 'user_keys')
        os.makedirs(self.keys_dir, exist_ok=True)
    
    def _get_private_key_path(self, username):
        return os.path.join(self.keys_dir, f"{username}_private.pem")
    
    def _get_public_key_path(self, username):
        return os.path.join(self.keys_dir, f"{username}_public.pem")
    
    def register(self, username, force_reregister=False):
        try:
            print(f"\nRegistering user: {username}")
            
            private_key_path = self._get_private_key_path(username)
            public_key_path = self._get_public_key_path(username)
            
            if os.path.exists(private_key_path) and not force_reregister:
                self.private_key = CryptoUtils.load_key_from_file(private_key_path)
                self.public_key = CryptoUtils.load_key_from_file(public_key_path)
                self.username = username
                return (False, "User already exists locally. Use Login instead.")
            
            print("Generating encryption keys...")
            private_key, public_key = CryptoUtils.generate_rsa_keypair()
            
            CryptoUtils.save_key_to_file(private_key, private_key_path)
            CryptoUtils.save_key_to_file(public_key, public_key_path)
            
            response = requests.post(
                f"{self.server_url}/api/register",
                json={
                    'username': username,
                    'public_key': CryptoUtils.encode_base64(public_key)
                }
            )
            
            if response.status_code == 201:
                print(f"Registration successful!")
                self.username = username
                self.private_key = private_key
                self.public_key = public_key
                return True
            elif response.status_code == 409:
                self.username = username
                self.private_key = private_key
                self.public_key = public_key
                return True
            else:
                print(f"Registration failed: {response.json().get('error')}")
                return False
                
        except Exception as e:
            print(f"Error: {str(e)}")
            return False
    
    def login(self, username):
        try:
            print(f"\nLogging in as: {username}")
            
            private_key_path = self._get_private_key_path(username)
            public_key_path = self._get_public_key_path(username)
            
            if not os.path.exists(private_key_path):
                print(f"No account found for {username}. Please register first.")
                return False
            
            self.private_key = CryptoUtils.load_key_from_file(private_key_path)
            self.public_key = CryptoUtils.load_key_from_file(public_key_path)
            self.username = username
            
            response = requests.get(f"{self.server_url}/api/users/{username}/public_key")
            if response.status_code == 404:
                print(f"User not registered on server. Please register first.")
                return False
            
            print(f"Login successful")
            return True
            
        except Exception as e:
            print(f"Error: {str(e)}")
            return False
    
    def upload_file(self, file_path):
        try:
            if not self.username or not self.private_key:
                print("Please login first")
                return None
            
            print(f"\nUploading: {file_path}")
            
            if not os.path.exists(file_path):
                print(f"File not found: {file_path}")
                return None
            
            with open(file_path, 'rb') as f:
                file_data = f.read()
            
            original_filename = os.path.basename(file_path)
            file_size = len(file_data)
            
            print("Encrypting file...")
            file_hash = CryptoUtils.compute_file_hash(file_data)
            aes_key = CryptoUtils.generate_aes_key()
            encrypted = CryptoUtils.encrypt_file_aes(file_data, aes_key)
            encrypted_aes_key = CryptoUtils.encrypt_aes_key_rsa(aes_key, self.public_key)
            
            file_id = str(uuid.uuid4())
            
            response = requests.post(
                f"{self.server_url}/api/upload",
                json={
                    'file_id': file_id,
                    'username': self.username,
                    'original_filename': original_filename,
                    'encrypted_data': CryptoUtils.encode_base64(encrypted['ciphertext']),
                    'iv': CryptoUtils.encode_base64(encrypted['iv']),
                    'encrypted_aes_key': CryptoUtils.encode_base64(encrypted_aes_key),
                    'file_hash': file_hash,
                    'file_size': file_size
                }
            )
            
            if response.status_code == 201:
                print(f"Upload successful (ID: {file_id})")
                return file_id
            else:
                print(f"Upload failed: {response.json().get('error')}")
                return None
                
        except Exception as e:
            print(f"Error: {str(e)}")
            return None
    
    def download_file(self, file_id, save_path=None):
        try:
            if not self.username or not self.private_key:
                print("Please login first")
                return None
            
            print(f"\nDownloading file...")
            
            response = requests.get(
                f"{self.server_url}/api/download/{file_id}",
                params={'username': self.username}
            )
            
            if response.status_code != 200:
                print(f"Download failed: {response.json().get('error')}")
                return None
            
            data = response.json()
            original_filename = data['original_filename']
            
            print("Decrypting file...")
            encrypted_data = CryptoUtils.decode_base64(data['encrypted_data'])
            iv = CryptoUtils.decode_base64(data['iv'])
            encrypted_aes_key = CryptoUtils.decode_base64(data['encrypted_aes_key'])
            stored_hash = data['file_hash']
            
            aes_key = CryptoUtils.decrypt_aes_key_rsa(encrypted_aes_key, self.private_key)
            file_data = CryptoUtils.decrypt_file_aes(encrypted_data, aes_key, iv)
            
            if CryptoUtils.verify_file_integrity(file_data, stored_hash):
                print("File integrity verified")
            else:
                print("Warning: File integrity check failed!")
                return None
            
            if save_path:
                with open(save_path, 'wb') as f:
                    f.write(file_data)
                print(f"Saved to: {save_path}")
            else:
                with open(original_filename, 'wb') as f:
                    f.write(file_data)
                print(f"Saved as: {original_filename}")
            
            return file_data
            
        except Exception as e:
            print(f"Error: {str(e)}")
            return None
    
    def list_files(self):
        try:
            if not self.username:
                print("Please login first")
                return []
            
            response = requests.get(
                f"{self.server_url}/api/files",
                params={'username': self.username}
            )
            
            if response.status_code != 200:
                print(f"Failed: {response.json().get('error')}")
                return []
            
            data = response.json()
            files = data['files']
            
            return files
            
        except Exception as e:
            print(f"Error: {str(e)}")
            return []
    
    def share_file(self, file_id, recipient_username):
        try:
            if not self.username or not self.private_key:
                print("Please login first")
                return False
            
            print(f"\nSharing file with {recipient_username}...")
            
            response = requests.get(
                f"{self.server_url}/api/users/{recipient_username}/public_key"
            )
            
            if response.status_code != 200:
                print(f"Recipient not found: {recipient_username}")
                return False
            
            recipient_public_key = CryptoUtils.decode_base64(response.json()['public_key'])
            
            response = requests.get(
                f"{self.server_url}/api/download/{file_id}",
                params={'username': self.username}
            )
            
            if response.status_code != 200:
                print(f"Failed to access file: {response.json().get('error')}")
                return False
            
            data = response.json()
            encrypted_aes_key = CryptoUtils.decode_base64(data['encrypted_aes_key'])
            
            aes_key = CryptoUtils.decrypt_aes_key_rsa(encrypted_aes_key, self.private_key)
            recipient_encrypted_key = CryptoUtils.encrypt_aes_key_rsa(aes_key, recipient_public_key)
            
            response = requests.post(
                f"{self.server_url}/api/share",
                json={
                    'file_id': file_id,
                    'owner': self.username,
                    'recipient': recipient_username,
                    'encrypted_aes_key': CryptoUtils.encode_base64(recipient_encrypted_key)
                }
            )
            
            if response.status_code == 200:
                print(f"File shared successfully with {recipient_username}")
                return True
            else:
                print(f"Sharing failed: {response.json().get('error')}")
                return False
                
        except Exception as e:
            print(f"Error: {str(e)}")
            return False
    
    def verify_file_integrity(self, file_id):
        try:
            if not self.username:
                print("Please login first")
                return False
            
            print(f"\nVerifying file integrity...")
            
            response = requests.get(
                f"{self.server_url}/api/verify/{file_id}",
                params={'username': self.username}
            )
            
            if response.status_code != 200:
                print(f"Failed: {response.json().get('error')}")
                return False
            
            stored_hash = response.json()['file_hash']
            
            file_data = self.download_file(file_id)
            
            if not file_data:
                return False
            
            current_hash = CryptoUtils.compute_file_hash(file_data)
            
            if current_hash == stored_hash:
                print("Integrity verification passed")
                return True
            else:
                print("Integrity verification failed - File has been modified!")
                return False
                
        except Exception as e:
            print(f"Error: {str(e)}")
            return False