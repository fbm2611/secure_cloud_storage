from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import os
import json
import sys
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.crypto_utils import CryptoUtils

app = Flask(__name__)
CORS(app)

SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
STORAGE_DIR = os.path.join(SERVER_DIR, 'storage')
USERS_DIR = os.path.join(STORAGE_DIR, 'users')
FILES_DIR = os.path.join(STORAGE_DIR, 'files')
METADATA_DIR = os.path.join(STORAGE_DIR, 'metadata')

os.makedirs(USERS_DIR, exist_ok=True)
os.makedirs(FILES_DIR, exist_ok=True)
os.makedirs(METADATA_DIR, exist_ok=True)


class CloudServer:
    
    @staticmethod
    def get_user_dir(username):
        user_dir = os.path.join(USERS_DIR, username)
        os.makedirs(user_dir, exist_ok=True)
        return user_dir
    
    @staticmethod
    def get_file_path(file_id):
        return os.path.join(FILES_DIR, f"{file_id}.enc")
    
    @staticmethod
    def get_metadata_path(file_id):
        return os.path.join(METADATA_DIR, f"{file_id}.json")
    
    @staticmethod
    def user_exists(username):
        user_file = os.path.join(USERS_DIR, username, 'public_key.pem')
        return os.path.exists(user_file)
    
    @staticmethod
    def save_user_public_key(username, public_key_pem):
        user_dir = CloudServer.get_user_dir(username)
        key_path = os.path.join(user_dir, 'public_key.pem')
        with open(key_path, 'wb') as f:
            f.write(public_key_pem)
    
    @staticmethod
    def get_user_public_key(username):
        key_path = os.path.join(USERS_DIR, username, 'public_key.pem')
        if not os.path.exists(key_path):
            return None
        with open(key_path, 'rb') as f:
            return f.read()
    
    @staticmethod
    def save_file(file_id, encrypted_data, iv):
        file_path = CloudServer.get_file_path(file_id)
        with open(file_path, 'wb') as f:
            f.write(iv)
            f.write(encrypted_data)
    
    @staticmethod
    def get_file(file_id):
        file_path = CloudServer.get_file_path(file_id)
        if not os.path.exists(file_path):
            return None, None
        
        with open(file_path, 'rb') as f:
            iv = f.read(16)
            ciphertext = f.read()
        
        return ciphertext, iv
    
    @staticmethod
    def save_metadata(file_id, metadata):
        metadata_path = CloudServer.get_metadata_path(file_id)
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
    
    @staticmethod
    def get_metadata(file_id):
        metadata_path = CloudServer.get_metadata_path(file_id)
        if not os.path.exists(metadata_path):
            return None
        
        with open(metadata_path, 'r') as f:
            return json.load(f)
    
    @staticmethod
    def list_user_files(username):
        user_files = []
        
        for filename in os.listdir(METADATA_DIR):
            if filename.endswith('.json'):
                file_id = filename[:-5]
                metadata = CloudServer.get_metadata(file_id)
                
                if metadata and username in metadata.get('authorized_users', []):
                    user_files.append({
                        'file_id': file_id,
                        'filename': metadata.get('original_filename'),
                        'owner': metadata.get('owner'),
                        'upload_date': metadata.get('upload_date'),
                        'file_size': metadata.get('file_size')
                    })
        
        return user_files


@app.route('/api/status', methods=['GET'])
def status():
    return jsonify({
        'status': 'online',
        'message': 'Secure Cloud Storage Server is running',
        'timestamp': datetime.now().isoformat()
    })


@app.route('/api/register', methods=['POST'])
def register_user():
    data = request.get_json()
    username = data.get('username')
    public_key_b64 = data.get('public_key')
    
    # Check if username and key are provided
    if not username or not public_key_b64:
        return jsonify({'error': 'Username and public key required'}), 400
    
    # Check if user already exists
    if CloudServer.user_exists(username):
        return jsonify({'error': 'User already exists'}), 409
    
    # Save the user
    public_key_pem = CryptoUtils.decode_base64(public_key_b64)
    CloudServer.save_user_public_key(username, public_key_pem)
    
    return jsonify({
        'message': f'User {username} registered successfully',
        'username': username
    }), 201


@app.route('/api/users/<username>/public_key', methods=['GET'])
def get_public_key(username):
    # Get the public key
    public_key = CloudServer.get_user_public_key(username)
    
    # Check if user exists
    if not public_key:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'username': username,
        'public_key': CryptoUtils.encode_base64(public_key)
    })


@app.route('/api/upload', methods=['POST'])
def upload_file():
    data = request.get_json()
    
    file_id = data.get('file_id')
    username = data.get('username')
    original_filename = data.get('original_filename')
    encrypted_data_b64 = data.get('encrypted_data')
    iv_b64 = data.get('iv')
    encrypted_aes_key_b64 = data.get('encrypted_aes_key')
    file_hash = data.get('file_hash')
    file_size = data.get('file_size')
    
    # Check if all required fields are present
    if not all([file_id, username, original_filename, encrypted_data_b64, 
               iv_b64, encrypted_aes_key_b64, file_hash]):
        return jsonify({'error': 'Missing required fields'}), 400
    
    # Check if user is registered
    if not CloudServer.user_exists(username):
        return jsonify({'error': 'User not registered'}), 404
    
    # Save the file
    encrypted_data = CryptoUtils.decode_base64(encrypted_data_b64)
    iv = CryptoUtils.decode_base64(iv_b64)
    CloudServer.save_file(file_id, encrypted_data, iv)
    
    # Save metadata
    metadata = {
        'file_id': file_id,
        'original_filename': original_filename,
        'owner': username,
        'upload_date': datetime.now().isoformat(),
        'file_hash': file_hash,
        'file_size': file_size,
        'authorized_users': [username],
        'encrypted_keys': {
            username: encrypted_aes_key_b64
        }
    }
    CloudServer.save_metadata(file_id, metadata)
    
    return jsonify({
        'message': 'File uploaded successfully',
        'file_id': file_id,
        'filename': original_filename
    }), 201


@app.route('/api/download/<file_id>', methods=['GET'])
def download_file(file_id):
    username = request.args.get('username')
    
    # Check if username is provided
    if not username:
        return jsonify({'error': 'Username required'}), 400
    
    # Get file metadata
    metadata = CloudServer.get_metadata(file_id)
    if not metadata:
        return jsonify({'error': 'File not found'}), 404
    
    # Check if user has access
    if username not in metadata.get('authorized_users', []):
        return jsonify({'error': 'Access denied'}), 403
    
    # Get the file data
    ciphertext, iv = CloudServer.get_file(file_id)
    if not ciphertext:
        return jsonify({'error': 'File data not found'}), 404
    
    # Get the encryption key
    encrypted_aes_key = metadata['encrypted_keys'].get(username)
    if not encrypted_aes_key:
        return jsonify({'error': 'Encryption key not found'}), 404
    
    return jsonify({
        'file_id': file_id,
        'original_filename': metadata['original_filename'],
        'encrypted_data': CryptoUtils.encode_base64(ciphertext),
        'iv': CryptoUtils.encode_base64(iv),
        'encrypted_aes_key': encrypted_aes_key,
        'file_hash': metadata['file_hash'],
        'owner': metadata['owner']
    })


@app.route('/api/files', methods=['GET'])
def list_files():
    username = request.args.get('username')
    
    # Check if username is provided
    if not username:
        return jsonify({'error': 'Username required'}), 400
    
    # Check if user is registered
    if not CloudServer.user_exists(username):
        return jsonify({'error': 'User not registered'}), 404
    
    # Get the list of files
    files = CloudServer.list_user_files(username)
    
    return jsonify({
        'username': username,
        'files': files,
        'count': len(files)
    })


@app.route('/api/share', methods=['POST'])
def share_file():
    data = request.get_json()
    
    file_id = data.get('file_id')
    owner = data.get('owner')
    recipient = data.get('recipient')
    encrypted_aes_key_b64 = data.get('encrypted_aes_key')
    
    # Check if all required fields are present
    if not all([file_id, owner, recipient, encrypted_aes_key_b64]):
        return jsonify({'error': 'Missing required fields'}), 400
    
    # Check if recipient exists
    if not CloudServer.user_exists(recipient):
        return jsonify({'error': 'Recipient not found'}), 404
    
    # Get file metadata
    metadata = CloudServer.get_metadata(file_id)
    if not metadata:
        return jsonify({'error': 'File not found'}), 404
    
    # Check if owner has access
    if owner not in metadata.get('authorized_users', []):
        return jsonify({'error': 'Access denied'}), 403
    
    # Add recipient to authorized users
    if recipient not in metadata['authorized_users']:
        metadata['authorized_users'].append(recipient)
    
    # Save the encryption key for recipient
    metadata['encrypted_keys'][recipient] = encrypted_aes_key_b64
    
    # Save updated metadata
    CloudServer.save_metadata(file_id, metadata)
    
    return jsonify({
        'message': f'File shared with {recipient} successfully',
        'file_id': file_id,
        'recipient': recipient
    })


@app.route('/api/verify/<file_id>', methods=['GET'])
def get_file_hash(file_id):
    username = request.args.get('username')
    
    # Check if username is provided
    if not username:
        return jsonify({'error': 'Username required'}), 400
    
    # Get file metadata
    metadata = CloudServer.get_metadata(file_id)
    if not metadata:
        return jsonify({'error': 'File not found'}), 404
    
    # Check if user has access
    if username not in metadata.get('authorized_users', []):
        return jsonify({'error': 'Access denied'}), 403
    
    return jsonify({
        'file_id': file_id,
        'file_hash': metadata['file_hash']
    })