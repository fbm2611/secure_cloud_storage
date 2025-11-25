import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from client.client_core import SecureCloudClient


class SecureCloudGUI:
    
    def __init__(self):
        self.client = SecureCloudClient()
        self.current_files = []
        
        self.root = tk.Tk()
        self.root.title("Secure Cloud Storage System")
        self.root.geometry("800x600")
        
        self.build_ui()
    
    def build_ui(self):
        
        top_frame = tk.Frame(self.root, bg="#e0e0e0", pady=10)
        top_frame.pack(fill=tk.X)
        
        tk.Label(top_frame, text="Username:", bg="#e0e0e0").pack(side=tk.LEFT, padx=5)
        
        self.username_entry = tk.Entry(top_frame, width=20)
        self.username_entry.pack(side=tk.LEFT, padx=5)
        
        self.register_btn = tk.Button(top_frame, text="Register", command=self.register_user, bg="#4CAF50", fg="white")
        self.register_btn.pack(side=tk.LEFT, padx=5)
        
        self.login_btn = tk.Button(top_frame, text="Login", command=self.login_user, bg="#2196F3", fg="white")
        self.login_btn.pack(side=tk.LEFT, padx=5)
        
        self.status_label = tk.Label(top_frame, text="Not logged in", bg="#e0e0e0", fg="red")
        self.status_label.pack(side=tk.LEFT, padx=20)
        
        action_frame = tk.Frame(self.root, bg="#f5f5f5", pady=10)
        action_frame.pack(fill=tk.X)
        
        tk.Label(action_frame, text="File Operations:", bg="#f5f5f5", font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=5)
        
        self.upload_btn = tk.Button(action_frame, text="Upload File", command=self.upload_file, state=tk.DISABLED)
        self.upload_btn.pack(side=tk.LEFT, padx=5)
        
        self.download_btn = tk.Button(action_frame, text="Download Selected", command=self.download_file, state=tk.DISABLED)
        self.download_btn.pack(side=tk.LEFT, padx=5)
        
        self.share_btn = tk.Button(action_frame, text="Share Selected", command=self.share_file, state=tk.DISABLED)
        self.share_btn.pack(side=tk.LEFT, padx=5)
        
        self.refresh_btn = tk.Button(action_frame, text="Refresh List", command=self.refresh_files, state=tk.DISABLED)
        self.refresh_btn.pack(side=tk.LEFT, padx=5)
        
        self.verify_btn = tk.Button(action_frame, text="Verify Integrity", command=self.verify_integrity, state=tk.DISABLED)
        self.verify_btn.pack(side=tk.LEFT, padx=5)
        
        list_frame = tk.Frame(self.root)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        tk.Label(list_frame, text="Your Files:", font=("Arial", 10, "bold")).pack(anchor=tk.W)
        
        columns = ("filename", "owner", "file_id")
        self.file_tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=8)
        
        self.file_tree.heading("filename", text="Filename")
        self.file_tree.heading("owner", text="Owner")
        self.file_tree.heading("file_id", text="File ID")
        
        self.file_tree.column("filename", width=250)
        self.file_tree.column("owner", width=150)
        self.file_tree.column("file_id", width=300)
        
        self.file_tree.pack(fill=tk.BOTH, expand=True)
        
        log_frame = tk.Frame(self.root)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        tk.Label(log_frame, text="Activity Log:", font=("Arial", 10, "bold")).pack(anchor=tk.W)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=10, state=tk.DISABLED, bg="#f9f9f9")
        self.log_text.pack(fill=tk.BOTH, expand=True)
    
    def log(self, message):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)
    
    def enable_buttons(self):
        self.upload_btn.config(state=tk.NORMAL)
        self.download_btn.config(state=tk.NORMAL)
        self.share_btn.config(state=tk.NORMAL)
        self.refresh_btn.config(state=tk.NORMAL)
        self.verify_btn.config(state=tk.NORMAL)
    
    def register_user(self):
        username = self.username_entry.get().strip()
        
        if not username:
            messagebox.showerror("Error", "Please enter a username")
            return
        
        self.log(f"Registering user: {username}")
        
        success = self.client.register(username)
        
        if success:
            self.status_label.config(text=f"Logged in as: {username}", fg="green")
            self.log("Registration successful")
            self.enable_buttons()
            self.refresh_files()
            messagebox.showinfo("Success", "Registration successful")
        else:
            self.log("Registration failed")
            messagebox.showwarning("Registration", "Registration failed")
    
    def login_user(self):
        username = self.username_entry.get().strip()
        
        if not username:
            messagebox.showerror("Error", "Please enter a username")
            return
        
        self.log(f"Logging in as: {username}")
        
        if self.client.login(username):
            self.status_label.config(text=f"Logged in as: {username}", fg="green")
            self.log(f"Successfully logged in as {username}")
            self.enable_buttons()
            self.refresh_files()
            messagebox.showinfo("Success", f"Logged in as {username}")
        else:
            self.log(f"Login failed for {username}")
            messagebox.showerror("Error", "Login failed. User may not exist.")
    
    def upload_file(self):
        if not self.client.username:
            messagebox.showerror("Error", "Please login first")
            return
        
        file_path = filedialog.askopenfilename(
            title="Select file to upload",
            filetypes=[("All Files", "*.*")]
        )
        
        if not file_path:
            return
        
        self.log(f"Uploading file: {os.path.basename(file_path)}")
        
        file_id = self.client.upload_file(file_path)
        
        if file_id:
            self.log(f"File uploaded successfully (ID: {file_id})")
            messagebox.showinfo("Success", "File uploaded successfully!")
            self.refresh_files()
        else:
            self.log("File upload failed")
            messagebox.showerror("Error", "File upload failed")
    
    def download_file(self):
        selected = self.file_tree.selection()
        
        if not selected:
            messagebox.showerror("Error", "Please select a file to download")
            return
        
        item = self.file_tree.item(selected[0])
        file_id = item['values'][2]
        filename = item['values'][0]
        
        save_path = filedialog.asksaveasfilename(
            title="Save file as",
            initialfile=filename,
            defaultextension=".*"
        )
        
        if not save_path:
            return
        
        self.log(f"Downloading file: {filename}")
        
        data = self.client.download_file(file_id, save_path)
        
        if data:
            self.log(f"File downloaded successfully to: {save_path}")
            messagebox.showinfo("Success", f"File downloaded to:\n{save_path}")
        else:
            self.log("File download failed")
            messagebox.showerror("Error", "File download failed")
    
    def share_file(self):
        selected = self.file_tree.selection()
        
        if not selected:
            messagebox.showerror("Error", "Please select a file to share")
            return
        
        item = self.file_tree.item(selected[0])
        file_id = item['values'][2]
        filename = item['values'][0]
        
        recipient = tk.simpledialog.askstring("Share File", f"Enter username to share '{filename}' with:")
        
        if not recipient:
            return
        
        self.log(f"Sharing file '{filename}' with {recipient}")
        
        if self.client.share_file(file_id, recipient):
            self.log(f"File shared successfully with {recipient}")
            messagebox.showinfo("Success", f"File shared with {recipient}!")
        else:
            self.log(f"Failed to share file with {recipient}")
            messagebox.showerror("Error", "File sharing failed")
    
    def refresh_files(self):
        if not self.client.username:
            return
        
        self.log("Refreshing file list...")
        
        for item in self.file_tree.get_children():
            self.file_tree.delete(item)
        
        files = self.client.list_files()
        
        self.current_files = files
        
        for f in files:
            self.file_tree.insert("", tk.END, values=(
                f['filename'],
                f['owner'],
                f['file_id']
            ))
        
        self.log(f"Found {len(files)} file(s)")
    
    def verify_integrity(self):
        selected = self.file_tree.selection()
        
        if not selected:
            messagebox.showerror("Error", "Please select a file to verify")
            return
        
        item = self.file_tree.item(selected[0])
        file_id = item['values'][2]
        filename = item['values'][0]
        
        self.log(f"Verifying integrity of: {filename}")
        
        if self.client.verify_file_integrity(file_id):
            self.log(f"Integrity verification passed for {filename}")
            messagebox.showinfo("Integrity Check", f"File '{filename}' is authentic and unmodified!")
        else:
            self.log(f"Integrity verification failed for {filename}")
            messagebox.showerror("Integrity Check", f"File '{filename}' may be corrupted or modified!")
    
    def run(self):
        self.log("Secure Cloud Storage System started")
        self.log("Please register or login to begin")
        self.root.mainloop()


import tkinter.simpledialog


def main():
    app = SecureCloudGUI()
    app.run()


if __name__ == "__main__":
    main()